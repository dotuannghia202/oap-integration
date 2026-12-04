package vn.bluetech.oapintegration.config;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Data
@Configuration
@ConfigurationProperties(prefix = "oap")
public class OapProperties {
    private String apiUri;
    private String privateKeyPath;

    private NumberVerificationConfig numberVerification = new NumberVerificationConfig();
    private OtpSmsConfig otpSms = new OtpSmsConfig();
    private MoVerificationConfig moVerification = new MoVerificationConfig();

    @Data
    public static class NumberVerificationConfig {
        private String clientId;
        private String redirectUri;
        private String scope;
    }

    @Data
    public static class OtpSmsConfig {
        private String clientId;
        private String scope;
    }

    @Data
    public static class MoVerificationConfig {
        private String clientId;
    }
}