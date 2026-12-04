package vn.bluetech.oapintegration.exception;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClientResponseException;

import java.time.Instant;

@Slf4j
@RestControllerAdvice
@RequiredArgsConstructor
public class GlobalExceptionHandler {

    private final ObjectMapper objectMapper;

    /**
     * 1. BẮT TOÀN BỘ LỖI HTTP (4xx, 5xx) DO OAP TRẢ VỀ KHI GỌI RESTCLIENT
     * Bao gồm: Mục X.2, X.3, X.4, X.5, X.6 (Trang 21, 22, 23)
     */
    @ExceptionHandler(RestClientResponseException.class)
    public ResponseEntity<OapErrorResponse> handleOapHttpException(RestClientResponseException ex) {
        int httpStatus = ex.getStatusCode().value();
        String rawBody = ex.getResponseBodyAsString();
        log.error("Lỗi khi gọi API OAP - HTTP {}: {}", httpStatus, rawBody);

        String errorCode = "UNKNOWN_OAP_ERROR";
        String message = ex.getStatusText();
        String logId = null;

        // Phân tích JSON trả về từ OAP (Xử lý cả 3 dạng cấu trúc lỗi của OAP)
        if (rawBody != null && !rawBody.isBlank()) {
            try {
                JsonNode root = objectMapper.readTree(rawBody);

                // Dạng 1: Lỗi OAuth2 / Lấy Token (Mục X.2, X.3) -> Có trường "error" và "error_description"
                if (root.hasNonNull("error")) {
                    errorCode = root.get("error").asText();
                    if (root.hasNonNull("error_description")) {
                        message = root.get("error_description").asText();
                    }
                }
                // Dạng 2: Lỗi Kiểm chứng SĐT & OTP SMS (Mục X.4, X.5) -> Có trường "code" và "message"
                else if (root.hasNonNull("code")) {
                    errorCode = root.get("code").asText();
                    if (root.hasNonNull("message")) {
                        message = root.get("message").asText();
                    }
                }
                // Dạng 3: Lỗi Nhắn tin xác thực MO (Mục X.6 - Trang 22, 23) -> Mã lỗi nằm ở trường "status"
                else if (root.hasNonNull("status")) {
                    JsonNode statusNode = root.get("status");
                    if (statusNode.isTextual()) {
                        // Trường hợp status là chuỗi mã lỗi: "INVALID_ARGUMENT", "NOT_FOUND", "INTERNAL"...
                        errorCode = statusNode.asText();
                    } else if (statusNode.isNumber()) {
                        // Trường hợp lỗi ở cổng API Gateway (401, 403, 429, 500, 503): status là con số
                        errorCode = mapGatewayHttpStatusToCode(statusNode.asInt());
                    }
                    if (root.hasNonNull("message")) {
                        message = root.get("message").asText();
                    }
                }

                // Lấy thêm logId nếu có (Dạng 3 - MO)
                if (root.hasNonNull("logId")) {
                    logId = root.get("logId").asText();
                }
            } catch (Exception parseEx) {
                log.warn("Không thể parse JSON lỗi từ OAP, giữ nguyên raw body", parseEx);
                message = rawBody;
            }
        } else {
            errorCode = mapGatewayHttpStatusToCode(httpStatus);
        }

        // Ánh xạ mã lỗi sang hành động khuyến nghị cho Mobile App / Backend theo Mục X
        String recommendedAction = resolveRecommendedAction(httpStatus, errorCode);

        OapErrorResponse errorResponse = OapErrorResponse.builder()
                .httpStatus(httpStatus)
                .errorCode(errorCode)
                .message(message)
                .recommendedAction(recommendedAction)
                .oapLogId(logId)
                .timestamp(Instant.now())
                .build();

        return ResponseEntity.status(httpStatus).body(errorResponse);
    }

    /**
     * 2. BẮT LỖI CHỦ ĐỘNG NÉM RA TỪ BACKEND (Ví dụ: Lỗi ở Redirect Callback Mục X.1 - Trang 20)
     */
    @ExceptionHandler(OapIntegrationException.class)
    public ResponseEntity<OapErrorResponse> handleCustomOapException(OapIntegrationException ex) {
        log.warn("OAP Business Exception: code={}, message={}", ex.getErrorCode(), ex.getMessage());

        OapErrorResponse errorResponse = OapErrorResponse.builder()
                .httpStatus(ex.getHttpStatus().value())
                .errorCode(ex.getErrorCode())
                .message(ex.getMessage())
                .recommendedAction(ex.getRecommendedAction())
                .timestamp(Instant.now())
                .build();

        return ResponseEntity.status(ex.getHttpStatus()).body(errorResponse);
    }

    /**
     * 3. BẮT LỖI KẾT NỐI MẠNG / TIMEOUT KHI GỌI SANG OAP
     */
    @ExceptionHandler(ResourceAccessException.class)
    public ResponseEntity<OapErrorResponse> handleNetworkTimeout(ResourceAccessException ex) {
        log.error("Không thể kết nối hoặc Timeout khi gọi tới OAP", ex);

        OapErrorResponse errorResponse = OapErrorResponse.builder()
                .httpStatus(HttpStatus.GATEWAY_TIMEOUT.value())
                .errorCode("TIMEOUT")
                .message("Cổng OAP tạm thời không phản hồi: " + ex.getMessage())
                .recommendedAction("RETRY_OR_FALLBACK: Thử lại hoặc chuyển sang phương thức xác thực dự phòng (MO/OTP SMS)")
                .timestamp(Instant.now())
                .build();

        return ResponseEntity.status(HttpStatus.GATEWAY_TIMEOUT).body(errorResponse);
    }

    /**
     * 4. BẮT CÁC LỖI HỆ THỐNG KHÁC (Lỗi ký JWT, cấu hình...)
     */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<OapErrorResponse> handleGeneralException(Exception ex) {
        log.error("Lỗi hệ thống nội bộ Backend SP", ex);

        OapErrorResponse errorResponse = OapErrorResponse.builder()
                .httpStatus(HttpStatus.INTERNAL_SERVER_ERROR.value())
                .errorCode("INTERNAL_SERVER_ERROR")
                .message(ex.getMessage())
                .recommendedAction("CONTACT_BACKEND_ADMIN: Kiểm tra lại cấu hình khoá RSA hoặc log trên server SP")
                .timestamp(Instant.now())
                .build();

        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(errorResponse);
    }

    // =========================================================================
    // HÀM TIỆN ÍCH TRA CỨU BẢNG MÃ LỖI MỤC X (TRANG 20, 21, 22, 23)
    // =========================================================================

    private String mapGatewayHttpStatusToCode(int httpStatus) {
        return switch (httpStatus) {
            case 401 -> "UNAUTHENTICATED";
            case 403 -> "PERMISSION_DENIED";
            case 404 -> "NOT_FOUND";
            case 429 -> "TOO_MANY_REQUESTS";
            case 500 -> "INTERNAL";
            case 503 -> "UNAVAILABLE";
            case 504 -> "TIMEOUT";
            default -> "HTTP_" + httpStatus;
        };
    }

    public static String resolveRecommendedAction(int httpStatus, String errorCode) {
        if (errorCode == null) return "UNKNOWN_ACTION";

        return switch (errorCode) {
            // --- Mục X.1: Lỗi trả về ở redirect_uri (Trang 20, 21) ---
            case "user_not_found" ->
                    "SWITCH_TO_CELLULAR_OR_FALLBACK: Không nhận diện được thuê bao 3G/4G/5G (do bật Wi-Fi/Hotspot). Yêu cầu tắt Wi-Fi hoặc chuyển sang Nhắn tin MO / OTP SMS.";
            case "consent_required" ->
                    "OPEN_CONSENT_URL: Thuê bao chưa đồng ý. Mở link trong error_description qua 3G/4G/5G rồi gọi lại API Xác thực thuê bao.";
            case "access_denied" ->
                    "FALLBACK_TO_MO_OR_OTP: Thuê bao từ chối đồng ý. Dừng Number Verification, chuyển sang phương thức xác thực khác.";
            case "server_error", "temporarily_unavailable", "UNAVAILABLE", "TIMEOUT", "INTERNAL" ->
                    "RETRY_LATER_OR_FALLBACK: Hệ thống OAP tạm thời gián đoạn. Thử lại sau hoặc chuyển phương thức xác thực khác.";

            // --- Mục X.2 & X.3: Lỗi OAuth2 & Lấy Token (Trang 21) ---
            case "invalid_request" ->
                    "CHECK_REQUEST_PARAMS: Kiểm tra lại tham số gửi lên (grant_type, code, redirect_uri, client_assertion hoặc claim trong JWT).";
            case "unauthorized_client" ->
                    "CHECK_CLIENT_ID: client_id không tồn tại hoặc chưa đăng ký dịch vụ trên OAP.";
            case "invalid_grant" ->
                    "RESTART_AUTHORIZE_FLOW: Mã code sai, đã hết hạn (quá 30 giây), đã dùng rồi, hoặc redirect_uri không khớp.";
            case "invalid_scope" ->
                    "CHECK_SCOPE: Xin scope không nằm trong gói đăng ký của client_id.";
            case "unsupported_grant_type" ->
                    "CHECK_GRANT_TYPE: grant_type chỉ chấp nhận authorization_code hoặc client_credentials.";
            case "invalid_client" ->
                    "CHECK_JWT_SIGNATURE: client_assertion thiếu, sai chữ ký RSA, sai aud, hết hạn, hoặc trùng jti.";

            // --- Mục X.4, X.5, X.6: Lỗi Kiểm chứng SĐT, OTP SMS & Nhắn tin MO (Trang 21, 22, 23) ---
            case "INVALID_ARGUMENT" ->
                    "CHECK_INPUT_FORMAT: Kiểm tra định dạng SĐT (phải là E.164 có dấu +, vd +84912345678), nội dung tin phải có {{code}} <= 160 ký tự, hoặc gọi verify khi phiên MO chưa ở trạng thái OTP_SENT.";
            case "ONE_TIME_PASSWORD_SMS.INVALID_OTP" ->
                    "PROMPT_REENTER_OTP: Mã OTP khách nhập bị sai nhưng VẪN CÒN LƯỢT. Giữ nguyên phiên (authenticationId / sessionId) và cho khách nhập lại.";
            case "ONE_TIME_PASSWORD_SMS.VERIFICATION_FAILED" ->
                    "REQUEST_NEW_OTP: Nhập sai OTP quá số lần quy định (thường là 5 lần). Phải gọi API gửi mã mới / tạo phiên mới.";
            case "ONE_TIME_PASSWORD_SMS.VERIFICATION_EXPIRED" ->
                    "REQUEST_NEW_OTP: Mã OTP đã hết hạn (quá 3 phút) hoặc phiên đã xác thực xong. Cần gửi mã mới.";
            case "ONE_TIME_PASSWORD_SMS.PHONE_NUMBER_NOT_ALLOWED" ->
                    "CHANGE_PHONE_NUMBER: Số điện thoại không hỗ trợ nhận mã (ví dụ số nước ngoài).";
            case "ONE_TIME_PASSWORD_SMS.PHONE_NUMBER_BLOCKED" ->
                    "FALLBACK_TO_MO: Số điện thoại này đang bị chặn nhận tin SMS OTP.";
            case "ONE_TIME_PASSWORD_SMS.MAX_OTP_CODES_EXCEEDED" ->
                    "WAIT_BEFORE_RETRY: Số điện thoại này đã yêu cầu quá nhiều mã OTP trong thời gian ngắn.";
            case "TOO_MANY_REQUESTS" ->
                    "SLOW_DOWN_REQUESTS: Gọi quá nhanh hoặc vượt quá TPS cho phép (Với MO status chỉ nên hỏi 2-3 giây/lần). Xem thời gian chờ trong message.";
            case "QUOTA_EXCEEDED" ->
                    "CONTACT_OAP_SUPPORT: Đã hết hạn mức (Quota) gửi OTP của đối tác (SP).";
            case "NOT_FOUND" ->
                    "CREATE_NEW_MO_SESSION: sessionId không tồn tại hoặc thuộc về client_id khác.";
            case "UNAUTHENTICATED" ->
                    "REFRESH_ACCESS_TOKEN: Token thiếu, sai, đã hết hạn (60s với NV, 3600s với OTP/MO) hoặc đã dùng rồi.";
            case "PERMISSION_DENIED" ->
                    "CHECK_API_SUBSCRIPTION: Token không có scope cần thiết, chưa đăng ký API này, hoặc gửi ngoài khung giờ cho phép.";

            default -> "CHECK_ERROR_MESSAGE: Xem chi tiết trong trường message (HTTP " + httpStatus + ").";
        };
    }
}