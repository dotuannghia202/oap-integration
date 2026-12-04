package vn.bluetech.oapintegration.exception;

import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.AccessLevel;
import lombok.Builder;
import lombok.Data;
import lombok.experimental.FieldDefaults;

import java.time.Instant;

@Data
@Builder
@JsonInclude(JsonInclude.Include.NON_NULL)
@FieldDefaults(level = AccessLevel.PRIVATE)
public class OapErrorResponse {
    int httpStatus;             // Mã HTTP (400, 401, 403, 404, 429, 503...)
    String errorCode;           // Mã lỗi chuẩn hóa (vd: ONE_TIME_PASSWORD_SMS.INVALID_OTP, invalid_grant...)
    String message;             // Thông báo lỗi gốc từ OAP hoặc mô tả tiếng Việt dễ hiểu
    String recommendedAction;   // Hướng dẫn cho Mobile App biết cần làm gì tiếp theo
    String oapLogId;            // Mã logId của OAP (nếu có ở luồng MO) để đối soát với nhà mạng
    Instant timestamp;          // Thời điểm xảy ra lỗi
}