package vn.bluetech.oapintegration.config;

import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import lombok.experimental.FieldDefaults;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import org.springframework.web.client.RestClient;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;

@Slf4j
@Configuration
@RequiredArgsConstructor
@FieldDefaults(level = AccessLevel.PRIVATE, makeFinal = true)

public class OapConfig {

    OapProperties oapProperties;
    ResourceLoader resourceLoader;

    //gắn sẵn địa chỉ gốc (baseUrl) của server OAP và đăng ký nó làm một Bean trong Spring Container
    @Bean
    public RestClient oapRestClient() {
        return RestClient.builder()
                .baseUrl(oapProperties.getApiUri())
                .build();
    }

    @Bean
    public RSAPrivateKey rsaPrivateKey() throws Exception {
        String keyPath = oapProperties.getPrivateKeyPath();

        if (keyPath != null && !keyPath.isBlank()) {
            log.info("Đang đọc khoá riêng SP từ file: {}", keyPath);
            Resource resource = resourceLoader.getResource(keyPath);
            String pemContent = new String(resource.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            return parsePrivateKeyFromPem(pemContent);
        }

        log.warn("Chưa cấu hình sp_private.pem -> Tự động sinh cặp khoá RSA 2048-bit tạm thời để TEST!");
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);
        KeyPair keyPair = keyGen.generateKeyPair();

        RSAPublicKey publicKey = (RSAPublicKey) keyPair.getPublic();
        String publicKeyPem = "-----BEGIN PUBLIC KEY-----\n" +
                Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(publicKey.getEncoded()) +
                "\n-----END PUBLIC KEY-----";
        log.info("sp_public.pem (Gửi file này cho OAP):\n{}", publicKeyPem);

        return (RSAPrivateKey) keyPair.getPrivate();
    }

    private RSAPrivateKey parsePrivateKeyFromPem(String pemContent) throws Exception {
        String privateKeyPEM = pemContent
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s+", "");

        byte[] encoded = Base64.getDecoder().decode(privateKeyPEM);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        return (RSAPrivateKey) keyFactory.generatePrivate(new PKCS8EncodedKeySpec(encoded));
    }
}