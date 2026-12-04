package vn.bluetech.oapintegration.controller;

import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import lombok.experimental.FieldDefaults;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import vn.bluetech.oapintegration.dto.OapDtos.*;
import vn.bluetech.oapintegration.service.OapService;
import vn.bluetech.oapintegration.util.OapJwtUtil;

import java.net.URI;
import java.util.Map;
import java.util.UUID;

@Slf4j
@RestController
@RequestMapping("/api/oap")
@RequiredArgsConstructor
@FieldDefaults(level = AccessLevel.PRIVATE, makeFinal = true)
public class OapAuthController {

    OapService oapService;
    OapJwtUtil oapJwtUtil;

    // =========================================================================
    // 1. ENDPOINT CHO LUỒNG NUMBER VERIFICATION
    // =========================================================================

    /**
     * Bước 1: Mobile App gọi API này (qua 3G/4G/5G) kèm SĐT người dùng vừa nhập.
     * Backend tạo URL /authorize kèm JWT 'request' và trả HTTP 302 Redirect sang OAP.
     */
    @GetMapping("/number-verification/start")
    public ResponseEntity<Void> startNumberVerification(@RequestParam("phoneNumber") String phoneNumber) throws Exception {
        String authorizeUrl = oapService.startNumberVerification(phoneNumber);
        log.info("Redirecting thiết bị sang OAP: {}", authorizeUrl);

        return ResponseEntity.status(HttpStatus.FOUND) // HTTP 302
                .location(URI.create(authorizeUrl))
                .build();
    }

    /**
     * Bước 2: Đây chính là 'redirect_uri' đã đăng ký với OAP (Trang 11).
     * OAP sẽ HTTP 302 Redirect thiết bị về đây kèm theo ?code=...&state=... hoặc ?error=...
     */
    @GetMapping("/number-verification/callback")
    public ResponseEntity<Map<String, Object>> handleOapCallback(
            @RequestParam(value = "code", required = false) String code,
            @RequestParam(value = "state", required = false) String state,
            @RequestParam(value = "error", required = false) String error,
            @RequestParam(value = "error_description", required = false) String errorDescription) throws Exception {

        return ResponseEntity.ok(oapService.handleNumberVerificationCallback(code, state, error, errorDescription));
    }

    // =========================================================================
    // 2. ENDPOINT CHO LUỒNG OTP SMS (Cách B - Trang 14, 15, 16)
    // =========================================================================

    @PostMapping("/otp-sms/send")
    public ResponseEntity<OtpSendResponse> sendOtp(@RequestBody OtpSendRequest request) throws Exception {
        return ResponseEntity.ok(oapService.sendOtpSms(request.getPhoneNumber(), request.getMessage()));
    }

    @PostMapping("/otp-sms/validate")
    public ResponseEntity<?> validateOtp(@RequestBody OtpValidateRequest request) throws Exception {
        oapService.validateOtpSms(request.getAuthenticationId(), request.getCode());
        return ResponseEntity.ok(Map.of("verified", true, "message", "Xác thực OTP thành công"));
    }

    // =========================================================================
    // 3. ENDPOINT CHO LUỒNG NHẮN TIN XÁC THỰC - MO (Cách A - Trang 16 -> 19)
    // =========================================================================

    @PostMapping("/mo/sessions")
    public ResponseEntity<MoSessionResponse> createMoSession(@RequestBody MoCreateSessionRequest request) throws Exception {
        return ResponseEntity.ok(oapService.createMoSession(request.getPhoneNumber(), request.getOtpMessage()));
    }

    @PostMapping("/mo/sessions/status")
    public ResponseEntity<MoSessionResponse> checkMoStatus(@RequestBody MoStatusRequest request) throws Exception {
        return ResponseEntity.ok(oapService.getMoSessionStatus(request.getSessionId()));
    }

    @PostMapping("/mo/sessions/verify")
    public ResponseEntity<MoSessionResponse> verifyMoOtp(@RequestBody MoVerifyOtpRequest request) throws Exception {
        return ResponseEntity.ok(oapService.verifyMoSessionOtp(request.getSessionId(), request.getCode()));
    }

    // =========================================================================
    // 4. ENDPOINT ĐỂ BẠN TEST KÝ JWT TRÊN LOCAL (Giống Phụ lục Trang 24)
    // =========================================================================

    @GetMapping("/debug/jwt")
    public Map<String, String> debugJwt() throws Exception {
        String state = UUID.randomUUID().toString();
        return Map.of(
                "1_authorize_url", oapService.buildAuthorizeUrl(state),
                "2_nv_client_assertion", oapJwtUtil.generateClientAssertion("sp-nv-client-id"),
                "3_otp_client_assertion", oapJwtUtil.generateClientAssertion("sp-otp-client-id"),
                "4_mo_client_assertion", oapJwtUtil.generateClientAssertion("sp-mo-client-id")
        );
    }
}
