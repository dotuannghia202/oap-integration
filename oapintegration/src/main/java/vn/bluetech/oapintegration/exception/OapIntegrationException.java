package vn.bluetech.oapintegration.exception;

import lombok.Getter;
import org.springframework.http.HttpStatus;

@Getter
public class OapIntegrationException extends RuntimeException {
    private final HttpStatus httpStatus;
    private final String errorCode;
    private final String recommendedAction;

    public OapIntegrationException(HttpStatus httpStatus, String errorCode, String message, String recommendedAction) {
        super(message);
        this.httpStatus = httpStatus;
        this.errorCode = errorCode;
        this.recommendedAction = recommendedAction;
    }
}