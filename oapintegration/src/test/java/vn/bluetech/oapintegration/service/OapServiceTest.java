package vn.bluetech.oapintegration.service;

import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpStatus;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.client.RestClientResponseException;
import org.springframework.web.util.UriComponentsBuilder;
import vn.bluetech.oapintegration.dto.OapDtos.MoSessionResponse;
import vn.bluetech.oapintegration.dto.OapDtos.OtpSendResponse;
import vn.bluetech.oapintegration.exception.OapIntegrationException;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest
class OapServiceTest {

    private static HttpServer mockOapServer;
    private static int mockOapPort;
    private static final Map<String, Function<HttpExchange, MockResponse>> routeHandlers = new ConcurrentHashMap<>();

    private record MockResponse(int status, String body) {}

    @Autowired
    private OapService oapService;

    @DynamicPropertySource
    static void registerProperties(DynamicPropertyRegistry registry) throws IOException {
        if (mockOapServer == null) {
            mockOapServer = HttpServer.create(new InetSocketAddress(0), 0);
            mockOapPort = mockOapServer.getAddress().getPort();
            mockOapServer.createContext("/apigw", exchange -> {
                String path = exchange.getRequestURI().getPath();
                Function<HttpExchange, MockResponse> handler = routeHandlers.get(path);
                MockResponse response = (handler != null)
                        ? handler.apply(exchange)
                        : new MockResponse(404, "{\"error\":\"not_found\"}");

                byte[] bytes = response.body().getBytes(StandardCharsets.UTF_8);
                if (response.status() == 204) {
                    exchange.sendResponseHeaders(204, -1);
                } else {
                    exchange.getResponseHeaders().set("Content-Type", "application/json");
                    exchange.sendResponseHeaders(response.status(), bytes.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(bytes);
                    }
                }
                exchange.close();
            });
            mockOapServer.start();
        }
        registry.add("oap.api-uri", () -> "http://localhost:" + mockOapPort + "/apigw");
    }

    @AfterAll
    static void stopMockServer() {
        if (mockOapServer != null) {
            mockOapServer.stop(0);
            mockOapServer = null;
        }
    }

    @BeforeEach
    void resetRoutes() {
        routeHandlers.clear();
    }

    @Nested
    class NumberVerificationFlow {

        @Test
        void startNumberVerification_blankPhoneNumber_throwsInvalidArgument() {
            assertThatThrownBy(() -> oapService.startNumberVerification("  "))
                    .isInstanceOf(OapIntegrationException.class)
                    .satisfies(ex -> {
                        OapIntegrationException oapEx = (OapIntegrationException) ex;
                        assertThat(oapEx.getHttpStatus()).isEqualTo(HttpStatus.BAD_REQUEST);
                        assertThat(oapEx.getErrorCode()).isEqualTo("INVALID_ARGUMENT");
                    });
        }

        @Test
        void startAndCallback_endToEndSuccess_verifiedTrue() throws Exception {
            String authorizeUrl = oapService.startNumberVerification("+84912345678");
            var queryParams = UriComponentsBuilder.fromUriString(authorizeUrl).build().getQueryParams();
            String state = queryParams.getFirst("state");
            String requestJwt = queryParams.getFirst("request");

            assertThat(authorizeUrl).startsWith("http://localhost:" + mockOapPort + "/apigw/authorize");
            assertThat(state).isNotBlank();

            SignedJWT parsedJwt = SignedJWT.parse(requestJwt);
            assertThat(parsedJwt.getHeader().getAlgorithm().getName()).isEqualTo("RS256");
            assertThat(parsedJwt.getJWTClaimsSet().getStringClaim("state")).isEqualTo(state);

            routeHandlers.put("/apigw/oauth2/token", exchange -> new MockResponse(200, """
                    {
                      "access_token": "mock-nv-access-token",
                      "token_type": "Bearer",
                      "expires_in": 60
                    }
                    """));
            routeHandlers.put("/apigw/number-verification/v1/verify", exchange -> new MockResponse(200, """
                    {
                      "devicePhoneNumberVerified": true
                    }
                    """));

            Map<String, Object> result = oapService.handleNumberVerificationCallback("mock-code", state, null, null);
            assertThat(result)
                    .containsEntry("phoneNumber", "+84912345678")
                    .containsEntry("devicePhoneNumberVerified", true);
        }

        @Test
        void startAndCallback_phoneMismatch_verifiedFalse() throws Exception {
            String authorizeUrl = oapService.startNumberVerification("+84912345678");
            String state = UriComponentsBuilder.fromUriString(authorizeUrl).build().getQueryParams().getFirst("state");

            routeHandlers.put("/apigw/oauth2/token", exchange -> new MockResponse(200, """
                    {
                      "access_token": "mock-nv-access-token",
                      "token_type": "Bearer",
                      "expires_in": 60
                    }
                    """));
            routeHandlers.put("/apigw/number-verification/v1/verify", exchange -> new MockResponse(200, """
                    {
                      "devicePhoneNumberVerified": false
                    }
                    """));

            Map<String, Object> result = oapService.handleNumberVerificationCallback("mock-code", state, null, null);
            assertThat(result)
                    .containsEntry("phoneNumber", "+84912345678")
                    .containsEntry("devicePhoneNumberVerified", false);
        }

        @Test
        void callback_oapErrors_mapToExpectedRecommendedActions() {
            assertOapCallbackError("user_not_found", "SWITCH_TO_CELLULAR_OR_FALLBACK");
            assertOapCallbackError("consent_required", "OPEN_CONSENT_URL");
            assertOapCallbackError("access_denied", "FALLBACK_TO_MO_OR_OTP");
            assertOapCallbackError("server_error", "RETRY_LATER_OR_FALLBACK");
        }

        @Test
        void callback_invalidState_throwsOapIntegrationException() {
            assertThatThrownBy(() -> oapService.handleNumberVerificationCallback(
                    "mock-code", "invalid-state", null, null))
                    .isInstanceOf(OapIntegrationException.class)
                    .satisfies(ex -> {
                        OapIntegrationException oapEx = (OapIntegrationException) ex;
                        assertThat(oapEx.getHttpStatus()).isEqualTo(HttpStatus.BAD_REQUEST);
                        assertThat(oapEx.getErrorCode()).isEqualTo("invalid_state");
                    });
        }

        @Test
        void callback_missingCode_throwsInvalidRequest() throws Exception {
            String authorizeUrl = oapService.startNumberVerification("+84912345678");
            String state = UriComponentsBuilder.fromUriString(authorizeUrl).build().getQueryParams().getFirst("state");

            assertThatThrownBy(() -> oapService.handleNumberVerificationCallback(
                    null, state, null, null))
                    .isInstanceOf(OapIntegrationException.class)
                    .satisfies(ex -> {
                        OapIntegrationException oapEx = (OapIntegrationException) ex;
                        assertThat(oapEx.getHttpStatus()).isEqualTo(HttpStatus.BAD_REQUEST);
                        assertThat(oapEx.getErrorCode()).isEqualTo("invalid_request");
                    });
        }

        @Test
        void callback_tokenExchangeErrorFromOap_throwsRestClientResponseException() throws Exception {
            String authorizeUrl = oapService.startNumberVerification("+84912345678");
            String state = UriComponentsBuilder.fromUriString(authorizeUrl).build().getQueryParams().getFirst("state");

            routeHandlers.put("/apigw/oauth2/token", exchange -> new MockResponse(400, """
                    {
                      "error": "invalid_grant",
                      "error_description": "Code expired"
                    }
                    """));

            assertThatThrownBy(() -> oapService.handleNumberVerificationCallback("expired-code", state, null, null))
                    .isInstanceOf(RestClientResponseException.class)
                    .satisfies(ex -> assertThat(((RestClientResponseException) ex).getStatusCode().value()).isEqualTo(400));
        }

        private void assertOapCallbackError(String errorCode, String expectedActionPrefix) {
            assertThatThrownBy(() -> oapService.handleNumberVerificationCallback(
                    null, "any-state", errorCode, "OAP error description"))
                    .isInstanceOf(OapIntegrationException.class)
                    .satisfies(ex -> {
                        OapIntegrationException oapEx = (OapIntegrationException) ex;
                        assertThat(oapEx.getHttpStatus()).isEqualTo(HttpStatus.BAD_REQUEST);
                        assertThat(oapEx.getErrorCode()).isEqualTo(errorCode);
                        assertThat(oapEx.getRecommendedAction()).startsWith(expectedActionPrefix);
                    });
        }
    }

    @Nested
    class OtpSmsFlow {

        @Test
        void sendAndValidate_success() throws Exception {
            routeHandlers.put("/apigw/oauth2/token", exchange -> new MockResponse(200, """
                    {
                      "access_token": "mock-otp-token",
                      "token_type": "Bearer",
                      "expires_in": 3600,
                      "scope": "one-time-password-sms:send-validate"
                    }
                    """));
            routeHandlers.put("/apigw/one-time-password-sms/v1/send-code", exchange -> new MockResponse(200, """
                    {
                      "authenticationId": "auth-id-123"
                    }
                    """));
            routeHandlers.put("/apigw/one-time-password-sms/v1/validate-code", exchange -> new MockResponse(204, ""));

            OtpSendResponse response = oapService.sendOtpSms("+84912345678", "Ma xac thuc ABC la {{code}}");
            assertThat(response.getAuthenticationId()).isEqualTo("auth-id-123");

            oapService.validateOtpSms("auth-id-123", "482193");
        }

        @Test
        void validate_invalidOtpFromOap_throwsRestClientResponseException() {
            routeHandlers.put("/apigw/oauth2/token", exchange -> new MockResponse(200, """
                    {
                      "access_token": "mock-otp-token",
                      "token_type": "Bearer",
                      "expires_in": 3600
                    }
                    """));
            routeHandlers.put("/apigw/one-time-password-sms/v1/validate-code", exchange -> new MockResponse(400, """
                    {
                      "status": 400,
                      "code": "ONE_TIME_PASSWORD_SMS.INVALID_OTP",
                      "message": "Invalid OTP code"
                    }
                    """));

            assertThatThrownBy(() -> oapService.validateOtpSms("auth-id-123", "000000"))
                    .isInstanceOf(RestClientResponseException.class)
                    .satisfies(ex -> assertThat(((RestClientResponseException) ex).getStatusCode().value()).isEqualTo(400));
        }
    }

    @Nested
    class MoVerificationFlow {

        @Test
        void moDirectMode_createAndStatusVerified_success() throws Exception {
            routeHandlers.put("/apigw/oauth2/token", exchange -> new MockResponse(200, """
                    {
                      "access_token": "mock-mo-token",
                      "token_type": "Bearer",
                      "expires_in": 3600
                    }
                    """));
            routeHandlers.put("/apigw/mo-verification/v1/sessions", exchange -> new MockResponse(200, """
                    {
                      "sessionId": "session-direct-1",
                      "status": "PENDING",
                      "mode": "DIRECT",
                      "shortCode": "1083",
                      "content": "XT 4821",
                      "smsUri": "sms:1083?body=XT%204821",
                      "expiresIn": 180
                    }
                    """));
            routeHandlers.put("/apigw/mo-verification/v1/sessions/status", exchange -> new MockResponse(200, """
                    {
                      "sessionId": "session-direct-1",
                      "status": "VERIFIED",
                      "mode": "DIRECT",
                      "verifiedAt": "2026-10-25T09:01:12"
                    }
                    """));

            MoSessionResponse created = oapService.createMoSession("+84912345678", null);
            assertThat(created.getMode()).isEqualTo("DIRECT");
            assertThat(created.getStatus()).isEqualTo("PENDING");

            MoSessionResponse status = oapService.getMoSessionStatus("session-direct-1");
            assertThat(status.getStatus()).isEqualTo("VERIFIED");
            assertThat(status.getVerifiedAt()).isEqualTo("2026-10-25T09:01:12");
        }

        @Test
        void moOtpMode_createStatusAndVerify_success() throws Exception {
            routeHandlers.put("/apigw/oauth2/token", exchange -> new MockResponse(200, """
                    {
                      "access_token": "mock-mo-token",
                      "token_type": "Bearer",
                      "expires_in": 3600
                    }
                    """));
            routeHandlers.put("/apigw/mo-verification/v1/sessions", exchange -> new MockResponse(200, """
                    {
                      "sessionId": "session-otp-1",
                      "status": "PENDING",
                      "mode": "OTP",
                      "shortCode": "1083",
                      "content": "XT 4821"
                    }
                    """));
            routeHandlers.put("/apigw/mo-verification/v1/sessions/status", exchange -> new MockResponse(200, """
                    {
                      "sessionId": "session-otp-1",
                      "status": "OTP_SENT",
                      "mode": "OTP"
                    }
                    """));
            routeHandlers.put("/apigw/mo-verification/v1/sessions/verify", exchange -> new MockResponse(200, """
                    {
                      "sessionId": "session-otp-1",
                      "status": "VERIFIED"
                    }
                    """));

            MoSessionResponse created = oapService.createMoSession("+84912345678", "Ma xac thuc ABC la {{code}}");
            assertThat(created.getMode()).isEqualTo("OTP");

            MoSessionResponse status = oapService.getMoSessionStatus("session-otp-1");
            assertThat(status.getStatus()).isEqualTo("OTP_SENT");

            MoSessionResponse verified = oapService.verifyMoSessionOtp("session-otp-1", "482193");
            assertThat(verified.getStatus()).isEqualTo("VERIFIED");
        }

        @Test
        void moStatus_notFoundFromOap_throwsRestClientResponseException() {
            routeHandlers.put("/apigw/oauth2/token", exchange -> new MockResponse(200, """
                    {
                      "access_token": "mock-mo-token",
                      "token_type": "Bearer",
                      "expires_in": 3600
                    }
                    """));
            routeHandlers.put("/apigw/mo-verification/v1/sessions/status", exchange -> new MockResponse(404, """
                    {
                      "status": "NOT_FOUND",
                      "message": "Session not found",
                      "logId": "log-123"
                    }
                    """));

            assertThatThrownBy(() -> oapService.getMoSessionStatus("missing-id"))
                    .isInstanceOf(RestClientResponseException.class)
                    .satisfies(ex -> assertThat(((RestClientResponseException) ex).getStatusCode().value()).isEqualTo(404));
        }
    }

    @Nested
    class ClientCredentialsCacheFlow {

        @Test
        void getClientCredentialsToken_reusesCachedTokenBeforeExpiry() throws Exception {
            AtomicInteger tokenRequestCount = new AtomicInteger(0);
            routeHandlers.put("/apigw/oauth2/token", exchange -> {
                tokenRequestCount.incrementAndGet();
                return new MockResponse(200, """
                        {
                          "access_token": "cached-token-value",
                          "token_type": "Bearer",
                          "expires_in": 3600
                        }
                        """);
            });

            String firstToken = oapService.getClientCredentialsToken("cache-test-client-id", null);
            String secondToken = oapService.getClientCredentialsToken("cache-test-client-id", null);

            assertThat(firstToken).isEqualTo("cached-token-value");
            assertThat(secondToken).isEqualTo("cached-token-value");
            assertThat(tokenRequestCount.get()).isEqualTo(1);
        }
    }
}
