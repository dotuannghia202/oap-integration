package vn.bluetech.oapintegration.controller;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.client.HttpClientErrorException;
import vn.bluetech.oapintegration.dto.OapDtos.*;
import vn.bluetech.oapintegration.exception.GlobalExceptionHandler;
import vn.bluetech.oapintegration.exception.OapIntegrationException;
import vn.bluetech.oapintegration.service.OapService;
import vn.bluetech.oapintegration.util.OapJwtUtil;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.hamcrest.Matchers.startsWith;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@WebMvcTest(OapAuthController.class)
@Import(GlobalExceptionHandler.class)
class OapAuthControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private OapService oapService;

    @MockitoBean
    private OapJwtUtil oapJwtUtil;

    @Nested
    class NumberVerificationEndpoints {

        @Test
        void startNumberVerification_returns302Redirect() throws Exception {
            String authorizeUrl = "https://p2aplus.vnptvas.vn/apigw/authorize?client_id=test&state=abc&request=jwt";
            when(oapService.startNumberVerification("+84912345678")).thenReturn(authorizeUrl);

            mockMvc.perform(get("/api/oap/number-verification/start")
                            .param("phoneNumber", "+84912345678"))
                    .andExpect(status().isFound())
                    .andExpect(header().string("Location", authorizeUrl));
        }

        @Test
        void handleOapCallback_success_returnsVerifiedResult() throws Exception {
            when(oapService.handleNumberVerificationCallback("auth-code", "state-123", null, null))
                    .thenReturn(Map.of(
                            "phoneNumber", "+84912345678",
                            "devicePhoneNumberVerified", true
                    ));

            mockMvc.perform(get("/api/oap/number-verification/callback")
                            .param("code", "auth-code")
                            .param("state", "state-123"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.phoneNumber").value("+84912345678"))
                    .andExpect(jsonPath("$.devicePhoneNumberVerified").value(true));
        }

        @Test
        void handleOapCallback_whenOapReturnsUserNotFound_returnsNormalizedError() throws Exception {
            when(oapService.handleNumberVerificationCallback(null, "state-123", "user_not_found", "Subscriber not found"))
                    .thenThrow(new OapIntegrationException(
                            HttpStatus.BAD_REQUEST,
                            "user_not_found",
                            "Subscriber not found",
                            "SWITCH_TO_CELLULAR_OR_FALLBACK: ..."
                    ));

            mockMvc.perform(get("/api/oap/number-verification/callback")
                            .param("error", "user_not_found")
                            .param("error_description", "Subscriber not found")
                            .param("state", "state-123"))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.httpStatus").value(400))
                    .andExpect(jsonPath("$.errorCode").value("user_not_found"))
                    .andExpect(jsonPath("$.recommendedAction", startsWith("SWITCH_TO_CELLULAR_OR_FALLBACK")));
        }
    }

    @Nested
    class OtpSmsEndpoints {

        @Test
        void otpSms_sendAndValidate_success() throws Exception {
            OtpSendResponse sendResponse = new OtpSendResponse();
            sendResponse.setAuthenticationId("auth-id-123");
            when(oapService.sendOtpSms("+84912345678", "Ma xac thuc la {{code}}")).thenReturn(sendResponse);
            doNothing().when(oapService).validateOtpSms("auth-id-123", "482193");

            mockMvc.perform(post("/api/oap/otp-sms/send")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {
                                      "phoneNumber": "+84912345678",
                                      "message": "Ma xac thuc la {{code}}"
                                    }
                                    """))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.authenticationId").value("auth-id-123"));

            mockMvc.perform(post("/api/oap/otp-sms/validate")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {
                                      "authenticationId": "auth-id-123",
                                      "code": "482193"
                                    }
                                    """))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.verified").value(true));
        }

        @Test
        void otpSms_whenOapReturnsInvalidOtp_returnsNormalizedOapError() throws Exception {
            String oapBody = """
                    {"status":400,"code":"ONE_TIME_PASSWORD_SMS.INVALID_OTP","message":"Invalid OTP"}
                    """;
            HttpClientErrorException ex = HttpClientErrorException.create(
                    HttpStatus.BAD_REQUEST,
                    "Bad Request",
                    HttpHeaders.EMPTY,
                    oapBody.getBytes(StandardCharsets.UTF_8),
                    StandardCharsets.UTF_8
            );
            when(oapService.sendOtpSms("+84912345678", "Ma xac thuc la {{code}}")).thenThrow(ex);

            mockMvc.perform(post("/api/oap/otp-sms/send")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {
                                      "phoneNumber": "+84912345678",
                                      "message": "Ma xac thuc la {{code}}"
                                    }
                                    """))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.errorCode").value("ONE_TIME_PASSWORD_SMS.INVALID_OTP"))
                    .andExpect(jsonPath("$.recommendedAction", startsWith("PROMPT_REENTER_OTP")));
        }
    }

    @Nested
    class MoVerificationEndpoints {

        @Test
        void moVerification_createStatusVerify_success() throws Exception {
            MoSessionResponse created = new MoSessionResponse();
            created.setSessionId("session-123");
            created.setStatus("PENDING");
            created.setShortCode("1083");

            MoSessionResponse status = new MoSessionResponse();
            status.setSessionId("session-123");
            status.setStatus("OTP_SENT");

            MoSessionResponse verified = new MoSessionResponse();
            verified.setSessionId("session-123");
            verified.setStatus("VERIFIED");

            when(oapService.createMoSession("+84912345678", "Ma xac thuc la {{code}}")).thenReturn(created);
            when(oapService.getMoSessionStatus("session-123")).thenReturn(status);
            when(oapService.verifyMoSessionOtp("session-123", "482193")).thenReturn(verified);

            mockMvc.perform(post("/api/oap/mo/sessions")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {
                                      "phoneNumber": "+84912345678",
                                      "otpMessage": "Ma xac thuc la {{code}}"
                                    }
                                    """))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.sessionId").value("session-123"))
                    .andExpect(jsonPath("$.status").value("PENDING"))
                    .andExpect(jsonPath("$.shortCode").value("1083"));

            mockMvc.perform(post("/api/oap/mo/sessions/status")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {
                                      "sessionId": "session-123"
                                    }
                                    """))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("OTP_SENT"));

            mockMvc.perform(post("/api/oap/mo/sessions/verify")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {
                                      "sessionId": "session-123",
                                      "code": "482193"
                                    }
                                    """))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("VERIFIED"));
        }

        @Test
        void moVerification_whenOapReturnsNotFound_returnsNormalizedErrorWithLogId() throws Exception {
            String oapBody = """
                    {"status":"NOT_FOUND","message":"Session not found","logId":"log-999"}
                    """;
            HttpClientErrorException ex = HttpClientErrorException.create(
                    HttpStatus.NOT_FOUND,
                    "Not Found",
                    HttpHeaders.EMPTY,
                    oapBody.getBytes(StandardCharsets.UTF_8),
                    StandardCharsets.UTF_8
            );
            when(oapService.getMoSessionStatus("missing-session")).thenThrow(ex);

            mockMvc.perform(post("/api/oap/mo/sessions/status")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {
                                      "sessionId": "missing-session"
                                    }
                                    """))
                    .andExpect(status().isNotFound())
                    .andExpect(jsonPath("$.errorCode").value("NOT_FOUND"))
                    .andExpect(jsonPath("$.oapLogId").value("log-999"))
                    .andExpect(jsonPath("$.recommendedAction", startsWith("CREATE_NEW_MO_SESSION")));
        }
    }

    @Nested
    class DebugEndpoints {

        @Test
        void debugJwt_returnsAuthorizeUrlAndAssertions() throws Exception {
            when(oapService.buildAuthorizeUrl(anyString())).thenReturn("https://p2aplus.vnptvas.vn/apigw/authorize?request=jwt");
            when(oapJwtUtil.generateClientAssertion(anyString())).thenReturn("signed-client-assertion");

            mockMvc.perform(get("/api/oap/debug/jwt"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$['1_authorize_url']").value("https://p2aplus.vnptvas.vn/apigw/authorize?request=jwt"))
                    .andExpect(jsonPath("$['2_nv_client_assertion']").value("signed-client-assertion"))
                    .andExpect(jsonPath("$['3_otp_client_assertion']").value("signed-client-assertion"))
                    .andExpect(jsonPath("$['4_mo_client_assertion']").value("signed-client-assertion"));
        }
    }
}
