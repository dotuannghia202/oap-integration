package vn.bluetech.oapintegration.util;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import lombok.experimental.FieldDefaults;
import org.springframework.stereotype.Component;
import vn.bluetech.oapintegration.config.OapProperties;

import java.security.interfaces.RSAPrivateKey;
import java.util.Date;
import java.util.UUID;

@Component
@RequiredArgsConstructor
@FieldDefaults(level = AccessLevel.PRIVATE, makeFinal = true)
public class OapJwtUtil {

    OapProperties oapProperties;
    RSAPrivateKey rsaPrivateKey;

    /**
     * Ký tham số 'request' cho API V. Xác thực thuê bao (Trang 10 & Trang 24)
     * aud bắt buộc = {api_uri}/authorize
     */
    public String generateAuthorizeRequestJwt(String state) throws Exception {
        String clientId = oapProperties.getNumberVerification().getClientId();
        String redirectUri = oapProperties.getNumberVerification().getRedirectUri();
        String scope = oapProperties.getNumberVerification().getScope();
        String aud = oapProperties.getApiUri() + "/authorize";

        Date now = new Date();
        Date exp = new Date(now.getTime() + 120 * 1000L); // Sống 120 giây (Trang 24: exp = now + 120, tối đa <= 300s)

        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256).build();

        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                .claim("client_id", clientId)
                .issuer(clientId)                   // iss = client_id
                .subject(clientId)                  // sub = client_id
                .audience(aud)                      // aud = {api_uri}/authorize
                .claim("response_type", "code")     // Cố định code
                .claim("redirect_uri", redirectUri)
                .claim("scope", scope)
                .claim("state", state)
                .issueTime(now)                     // iat
                .notBeforeTime(now)                 // nbf = iat
                .expirationTime(exp)                // exp
                .jwtID(UUID.randomUUID().toString())// jti mới mỗi lần
                .build();

        return sign(header, claimsSet);
    }

    /**
     * Ký tham số 'client_assertion' cho API VI. Lấy token (Trang 12, 13 & Trang 24)
     * Dùng chung cho cả đổi code (NV) và client_credentials (OTP SMS, MO)
     * Tham số truyền vào là clientId của dịch vụ tương ứng.
     * aud bắt buộc = {api_uri}/oauth2/token
     */
    public String generateClientAssertion(String clientId) throws Exception {
        String aud = oapProperties.getApiUri() + "/oauth2/token";

        Date now = new Date();
        Date exp = new Date(now.getTime() + 120 * 1000L); // Sống 120 giây (<= 300s)

        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256).build();

        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                .issuer(clientId)                   // iss = client_id của API cần gọi
                .subject(clientId)                  // sub = client_id của API cần gọi
                .audience(aud)                      // aud = {api_uri}/oauth2/token
                .issueTime(now)                     // iat
                .notBeforeTime(now)                 // nbf = iat
                .expirationTime(exp)                // exp
                .jwtID(UUID.randomUUID().toString())// jti mới mỗi lần
                .build();

        return sign(header, claimsSet);
    }

    private String sign(JWSHeader header, JWTClaimsSet claimsSet) throws Exception {
        SignedJWT signedJWT = new SignedJWT(header, claimsSet);
        JWSSigner signer = new RSASSASigner(rsaPrivateKey);
        signedJWT.sign(signer);
        return signedJWT.serialize();
    }
}