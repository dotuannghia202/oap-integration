package vn.bluetech.oapintegration.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

public class OapDtos {

    // 1. DTO Hứng kết quả API Lấy Token (Mục VI - Trang 12, 13)
    @Data
    public static class TokenResponse {
        @JsonProperty("access_token")
        private String accessToken;

        @JsonProperty("token_type")
        private String tokenType;

        @JsonProperty("expires_in")
        private Long expiresIn;

        @JsonProperty("id_token")
        private String idToken;

        private String scope;
    }

    // 2. DTO cho API Kiểm chứng SĐT (Mục VII - Trang 14)
    // Lưu ý: Chỉ gửi đúng 1 trong 2 trường phoneNumber hoặc hashedPhoneNumber
    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public static class NumberVerifyRequest {
        private String phoneNumber;
        private String hashedPhoneNumber;
    }

    @Data
    public static class NumberVerifyResponse {
        private boolean devicePhoneNumberVerified;
    }

    // 3. DTO cho API OTP SMS (Mục VIII - Trang 15, 16)
    @Data
    @AllArgsConstructor
    @NoArgsConstructor
    public static class OtpSendRequest {
        private String phoneNumber; // Dạng E.164 (+84912345678)
        private String message;     // Bắt buộc chứa {{code}}, tối đa 160 ký tự
    }

    @Data
    public static class OtpSendResponse {
        private String authenticationId;
    }

    @Data
    @AllArgsConstructor
    @NoArgsConstructor
    public static class OtpValidateRequest {
        private String authenticationId;
        private String code;
    }

    // 4. DTO cho API Nhắn tin xác thực - MO (Mục IX - Trang 17, 18, 19)
    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public static class MoCreateSessionRequest {
        private String phoneNumber; // +84912345678
        private String otpMessage;  // Tuỳ chọn (chỉ dùng ở chế độ OTP)
    }

    @Data
    public static class MoSessionResponse {
        private String sessionId;
        private String status;      // PENDING, VERIFIED, OTP_SENDING, OTP_SENT, EXPIRED, FAILED, CANCELLED
        private String mode;        // DIRECT hoặc OTP
        private String shortCode;   // Đầu số (vd: 1083)
        private String content;     // Cú pháp nhắn (vd: XT 4821)
        private String smsUri;      // sms:1083?body=XT%204821
        private Integer expiresIn;
        private String expiresAt;
        private String verifiedAt;
    }

    @Data
    @AllArgsConstructor
    @NoArgsConstructor
    public static class MoStatusRequest {
        private String sessionId;
    }

    @Data
    @AllArgsConstructor
    @NoArgsConstructor
    public static class MoVerifyOtpRequest {
        private String sessionId;
        private String code;
    }
}