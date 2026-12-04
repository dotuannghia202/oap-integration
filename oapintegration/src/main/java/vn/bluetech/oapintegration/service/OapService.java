package vn.bluetech.oapintegration.service;

import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import lombok.experimental.FieldDefaults;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.util.UriComponentsBuilder;
import vn.bluetech.oapintegration.config.OapProperties;
import vn.bluetech.oapintegration.dto.OapDtos.*;
import vn.bluetech.oapintegration.exception.GlobalExceptionHandler;
import vn.bluetech.oapintegration.exception.OapIntegrationException;
import vn.bluetech.oapintegration.util.OapJwtUtil;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

@Slf4j
@Service
@RequiredArgsConstructor
@FieldDefaults(level = AccessLevel.PRIVATE, makeFinal = true)
public class OapService {

    private static final String ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    RestClient oapRestClient;
    OapProperties oapProperties;
    OapJwtUtil oapJwtUtil;

    // Cache lưu token client_credentials (sống 1 giờ) theo client_id
    //dùng để lưu tạm token xác thực trong RAM
    private record CachedToken(String accessToken, Instant expiresAt) {}
    Map<String, CachedToken> tokenCache = new ConcurrentHashMap<>();

    // Lưu tạm state -> phoneNumber cần kiểm chứng (Thực tế sản phẩm nên lưu vào Redis với TTL 5 phút)
    Map<String, String> statePhoneStore = new ConcurrentHashMap<>();

    // =========================================================================
    // PHẦN 1: LUỒNG NUMBER VERIFICATION (Mục IV, V, VI.1, VII - Trang 9 -> 14)
    // =========================================================================

    /**
     * API 1: Tạo URL Xác thực thuê bao để Mobile App mở qua 3G/4G/5G (Mục V - Trang 9, 10, 11)
     * GET {api_uri}/authorize?client_id=...&state=...&request=...
     */
    /**
     * API 1: Tạo state, lưu ánh xạ state -> phoneNumber và trả về URL /authorize (Mục V - Trang 9, 10, 11)
     */
    public String startNumberVerification(String phoneNumber) throws Exception {
        if (phoneNumber == null || phoneNumber.isBlank()) {
            throw new OapIntegrationException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_ARGUMENT",
                    "Số điện thoại không được để trống",
                    GlobalExceptionHandler.resolveRecommendedAction(HttpStatus.BAD_REQUEST.value(), "INVALID_ARGUMENT")
            );
        }
        String state = UUID.randomUUID().toString();
        statePhoneStore.put(state, phoneNumber);
        return buildAuthorizeUrl(state);
    }

    /**
     * Xử lý callback từ OAP trả về redirect_uri: kiểm tra lỗi OAP (Mục X.1), xác thực state (CSRF),
     * đổi code lấy access_token và gọi API kiểm chứng SĐT.
     */
    public Map<String, Object> handleNumberVerificationCallback(
            String code,
            String state,
            String error,
            String errorDescription) throws Exception {

        if (error != null) {
            log.warn("Number Verification thất bại từ OAP: error={}, desc={}", error, errorDescription);
            String message = (errorDescription != null && !errorDescription.isBlank())
                    ? errorDescription
                    : "Number Verification thất bại từ OAP";
            String recommendedAction = GlobalExceptionHandler.resolveRecommendedAction(HttpStatus.BAD_REQUEST.value(), error);
            throw new OapIntegrationException(HttpStatus.BAD_REQUEST, error, message, recommendedAction);
        }

        String phoneNumber = (state != null) ? statePhoneStore.remove(state) : null;
        if (phoneNumber == null) {
            throw new OapIntegrationException(
                    HttpStatus.BAD_REQUEST,
                    "invalid_state",
                    "State không hợp lệ hoặc đã hết hạn",
                    "RESTART_AUTHORIZE_FLOW: Bắt đầu lại luồng Number Verification."
            );
        }

        if (code == null || code.isBlank()) {
            throw new OapIntegrationException(
                    HttpStatus.BAD_REQUEST,
                    "invalid_request",
                    "Thiếu mã code từ OAP callback",
                    GlobalExceptionHandler.resolveRecommendedAction(HttpStatus.BAD_REQUEST.value(), "invalid_request")
            );
        }

        TokenResponse tokenResponse = exchangeCodeForToken(code);
        if (tokenResponse == null || tokenResponse.getAccessToken() == null) {
            throw new OapIntegrationException(
                    HttpStatus.BAD_GATEWAY,
                    "invalid_token_response",
                    "Không lấy được access_token từ OAP",
                    "RETRY_LATER_OR_FALLBACK: Thử lại hoặc chuyển sang phương thức xác thực dự phòng (MO/OTP SMS)."
            );
        }

        boolean isVerified = verifyPhoneNumber(tokenResponse.getAccessToken(), phoneNumber);
        return Map.of(
                "phoneNumber", phoneNumber,
                "devicePhoneNumberVerified", isVerified
        );
    }

    public String buildAuthorizeUrl(String state) throws Exception {
        String clientId = oapProperties.getNumberVerification().getClientId();
        String requestJwt = oapJwtUtil.generateAuthorizeRequestJwt(state);

        return UriComponentsBuilder.fromHttpUrl(oapProperties.getApiUri() + "/authorize")
                .queryParam("client_id", clientId)
                .queryParam("state", state)
                .queryParam("request", requestJwt)
                .toUriString();
    }

    /**
     * API 2.1: Đổi code lấy access_token (Mục VI.1 - Trang 11, 12)
     * Phải gọi trong vòng 30 giây kể từ khi nhận code. Token trả về sống 60 giây, dùng 1 lần.
     */
    public TokenResponse exchangeCodeForToken(String code) throws Exception {
        String clientId = oapProperties.getNumberVerification().getClientId();
        String redirectUri = oapProperties.getNumberVerification().getRedirectUri();
        String clientAssertion = oapJwtUtil.generateClientAssertion(clientId);

        MultiValueMap<String, String> formData = new LinkedMultiValueMap<>();
        formData.add("grant_type", "authorization_code");
        formData.add("code", code);
        formData.add("redirect_uri", redirectUri);
        formData.add("client_assertion_type", ASSERTION_TYPE);
        formData.add("client_assertion", clientAssertion);

        return oapRestClient.post()
                .uri("/oauth2/token")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(formData)
                .retrieve()
                .body(TokenResponse.class);
    }

    /**
     * API 3: Kiểm chứng SĐT (Mục VII - Trang 14)
     * POST {api_uri}/number-verification/v1/verify
     */
    public boolean verifyPhoneNumber(String accessToken, String phoneNumber) {
        NumberVerifyRequest body = NumberVerifyRequest.builder()
                .phoneNumber(phoneNumber) // Định dạng E.164, vd: +84912345678
                .build();

        NumberVerifyResponse response = oapRestClient.post()
                .uri("/number-verification/v1/verify")
                .header("Authorization", "Bearer " + accessToken)
                .header("x-correlator", UUID.randomUUID().toString())
                .contentType(MediaType.APPLICATION_JSON)
                .body(body)
                .retrieve()
                .body(NumberVerifyResponse.class);

        return response != null && response.isDevicePhoneNumberVerified();
    }

    // =========================================================================
    // PHẦN 2: LẤY TOKEN CLIENT_CREDENTIALS & CACHE 1 GIỜ (Mục VI.2 - Trang 13)
    // =========================================================================

    public String getClientCredentialsToken(String clientId, String scope) throws Exception {
        CachedToken cached = tokenCache.get(clientId);
        // Nếu trong cache còn hạn (trừ hao 60 giây an toàn) thì dùng lại luôn
        if (cached != null && Instant.now().isBefore(cached.expiresAt().minusSeconds(60))) {
            return cached.accessToken();
        }

        log.info("Đang xin token client_credentials mới cho client_id: {}", clientId);
        String clientAssertion = oapJwtUtil.generateClientAssertion(clientId);

        MultiValueMap<String, String> formData = new LinkedMultiValueMap<>();
        formData.add("grant_type", "client_credentials");
        if (scope != null && !scope.isBlank()) {
            formData.add("scope", scope); // OTP SMS có scope, còn MO bỏ trống scope
        }
        formData.add("client_assertion_type", ASSERTION_TYPE);
        formData.add("client_assertion", clientAssertion);

        TokenResponse response = oapRestClient.post()
                .uri("/oauth2/token")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(formData)
                .retrieve()
                .body(TokenResponse.class);

        if (response != null && response.getAccessToken() != null) {
            long expiresIn = response.getExpiresIn() != null ? response.getExpiresIn() : 3600L;
            tokenCache.put(clientId, new CachedToken(response.getAccessToken(), Instant.now().plusSeconds(expiresIn)));
            return response.getAccessToken();
        }
        throw new IllegalStateException("Không lấy được access_token từ OAP");
    }

    // =========================================================================
    // PHẦN 3: LUỒNG API OTP SMS (Mục VIII - Trang 14, 15, 16)
    // =========================================================================

    /**
     * API 4: Gửi mã OTP (Mục VIII.1 - Trang 14, 15)
     * POST {api_uri}/one-time-password-sms/v1/send-code
     */
    public OtpSendResponse sendOtpSms(String phoneNumber, String message) throws Exception {
        String token = getClientCredentialsToken(
                oapProperties.getOtpSms().getClientId(),
                oapProperties.getOtpSms().getScope()
        );

        return oapRestClient.post()
                .uri("/one-time-password-sms/v1/send-code")
                .header("Authorization", "Bearer " + token)
                .header("x-correlator", UUID.randomUUID().toString())
                .contentType(MediaType.APPLICATION_JSON)
                .body(new OtpSendRequest(phoneNumber, message))
                .retrieve()
                .body(OtpSendResponse.class);
    }

    /**
     * API 5: Xác thực mã OTP (Mục VIII.2 - Trang 15, 16)
     * POST {api_uri}/one-time-password-sms/v1/validate-code
     * Thành công OAP trả HTTP 204 (No Content)
     */
    public void validateOtpSms(String authenticationId, String code) throws Exception {
        String token = getClientCredentialsToken(
                oapProperties.getOtpSms().getClientId(),
                oapProperties.getOtpSms().getScope()
        );

        oapRestClient.post()
                .uri("/one-time-password-sms/v1/validate-code")
                .header("Authorization", "Bearer " + token)
                .header("x-correlator", UUID.randomUUID().toString())
                .contentType(MediaType.APPLICATION_JSON)
                .body(new OtpValidateRequest(authenticationId, code))
                .retrieve()
                .toBodilessEntity(); // Hứng HTTP 204 No Content
    }

    // =========================================================================
    // PHẦN 4: LUỒNG API NHẮN TIN XÁC THỰC - MO (Mục IX - Trang 16 -> 19)
    // =========================================================================

    private String getMoToken() throws Exception {
        // Mục VI.2 (Trang 13): Nhắn tin xác thực bỏ trống scope
        return getClientCredentialsToken(oapProperties.getMoVerification().getClientId(), null);
    }

    /**
     * API 6: Tạo phiên nhắn tin xác thực (Mục IX.1 - Trang 17)
     * POST {api_uri}/mo-verification/v1/sessions
     */
    public MoSessionResponse createMoSession(String phoneNumber, String otpMessage) throws Exception {
        String token = getMoToken();
        MoCreateSessionRequest body = MoCreateSessionRequest.builder()
                .phoneNumber(phoneNumber)
                .otpMessage(otpMessage)
                .build();

        return oapRestClient.post()
                .uri("/mo-verification/v1/sessions")
                .header("Authorization", "Bearer " + token)
                .header("x-correlator", UUID.randomUUID().toString())
                .contentType(MediaType.APPLICATION_JSON)
                .body(body)
                .retrieve()
                .body(MoSessionResponse.class);
    }

    /**
     * API 7: Hỏi trạng thái phiên (Mục IX.2 - Trang 18)
     * POST {api_uri}/mo-verification/v1/sessions/status
     */
    public MoSessionResponse getMoSessionStatus(String sessionId) throws Exception {
        String token = getMoToken();
        return oapRestClient.post()
                .uri("/mo-verification/v1/sessions/status")
                .header("Authorization", "Bearer " + token)
                .header("x-correlator", UUID.randomUUID().toString())
                .contentType(MediaType.APPLICATION_JSON)
                .body(new MoStatusRequest(sessionId))
                .retrieve()
                .body(MoSessionResponse.class);
    }

    /**
     * API 8: Nhập mã ở chế độ MO-OTP (Mục IX.3 - Trang 19)
     * POST {api_uri}/mo-verification/v1/sessions/verify
     */
    public MoSessionResponse verifyMoSessionOtp(String sessionId, String code) throws Exception {
        String token = getMoToken();
        return oapRestClient.post()
                .uri("/mo-verification/v1/sessions/verify")
                .header("Authorization", "Bearer " + token)
                .header("x-correlator", UUID.randomUUID().toString())
                .contentType(MediaType.APPLICATION_JSON)
                .body(new MoVerifyOtpRequest(sessionId, code))
                .retrieve()
                .body(MoSessionResponse.class);
    }
}