package com.example.nhom2_userservice.services;

import com.example.nhom2_userservice.entities.User;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import jakarta.annotation.PostConstruct;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Date;
import java.util.Map;

@Service
public class JwtService {

    @Value("${app.security.jwt.private-key}")
    private String privateKeyString;

    @Value("${app.security.jwt.public-key}")
    private String publicKeyString;

    @Value("${app.security.jwt.expiration}")
    private long jwtExpiration;

    private RSAPrivateKey privateKey;
    private RSAPublicKey publicKey;

    @PostConstruct
    public void init() throws Exception {
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");

        // Load Private Key
        byte[] keyBytes = Base64.getDecoder().decode(privateKeyString);
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(keyBytes);
        this.privateKey = (RSAPrivateKey) keyFactory.generatePrivate(keySpec);

        // Load Public Key
        byte[] pubKeyBytes = Base64.getDecoder().decode(publicKeyString);
        X509EncodedKeySpec pubKeySpec = new X509EncodedKeySpec(pubKeyBytes);
        this.publicKey = (RSAPublicKey) keyFactory.generatePublic(pubKeySpec);
    }

    public JWTClaimsSet validateTokenAndGetClaims(String token) {
        try {
            // 1. Parse chuỗi token thành object SignedJWT
            SignedJWT signedJWT = SignedJWT.parse(token);

            // 2. Tạo Verifier sử dụng Public Key để kiểm tra chữ ký
            JWSVerifier verifier = new RSASSAVerifier(this.publicKey);

            // 3. Xác minh chữ ký
            if (!signedJWT.verify(verifier)) {
                throw new RuntimeException("Chữ ký token không hợp lệ hoặc đã bị sửa đổi!");
            }

            // 4. Lấy Payload (Claims) và kiểm tra thời gian hết hạn
            JWTClaimsSet claims = signedJWT.getJWTClaimsSet();
            if (new Date().after(claims.getExpirationTime())) {
                throw new RuntimeException("Token đã hết hạn!");
            }

            return claims; // Trả về toàn bộ dữ liệu chứa trong token
        } catch (Exception e) {
            System.out.println("Lỗi xác thực JWT: " + e.getMessage());
            return null;
        }
    }

    // Hàm tạo Token sử dụng Nimbus
    public String generateToken(User user) {
        try {
            // 1. Tạo Signer với Private Key
            JWSSigner signer = new RSASSASigner(this.privateKey);

            // 2. Thiết lập Claims (Payload)
            JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                    .subject(user.getUsername())
                    .claim("userId", user.getId())
                    .claim("role", "USER")
                    .issueTime(new Date())
                    .expirationTime(new Date(System.currentTimeMillis() + jwtExpiration))
                    .build();

            // 3. Tạo Header với thuật toán RS256 và Key ID (Tùy chọn nhưng tốt)
            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                    .keyID("tobo-auth-key-1") // ID của key để các service dễ quản lý
                    .build();

            // 4. Ký token
            SignedJWT signedJWT = new SignedJWT(header, claimsSet);
            signedJWT.sign(signer);

            // 5. Trả về chuỗi JWT
            return signedJWT.serialize();

        } catch (JOSEException e) {
            throw new RuntimeException("Lỗi khi tạo JWT token", e);
        }
    }

    // Tạo cấu trúc JWK Set (Đúng chuẩn AWS Cognito / OAuth2)
    public Map<String, Object> getJwkSet() {
        RSAKey rsaJWK = new RSAKey.Builder(this.publicKey)
                .keyID("tobo-auth-key-1") // Phải khớp với keyID ở trên
                .algorithm(JWSAlgorithm.RS256)
                .build();

        // Chuyển RSAKey thành JWKSet chuẩn
        JWKSet jwkSet = new JWKSet(rsaJWK);
        return jwkSet.toJSONObject();
    }
}