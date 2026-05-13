package com.example.nhom2_userservice.services;

import com.example.nhom2_userservice.entities.User;
import com.example.nhom2_userservice.repositories.UserRepository;
import io.github.resilience4j.circuitbreaker.annotation.CircuitBreaker;
import io.github.resilience4j.ratelimiter.annotation.RateLimiter;
import lombok.AllArgsConstructor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
@AllArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;

    public User register(String username, String password) {
        if (userRepository.existsByUsername(username)) {
            throw new RuntimeException("Username đã tồn tại!");
        }
        User user = new User();
        user.setUsername(username);
        user.setPassword(passwordEncoder.encode(password));
        return userRepository.save(user);
    }

    @CircuitBreaker(name = "myApiConfig", fallbackMethod = "fallbackResponse")
    @RateLimiter(name = "myApiConfig", fallbackMethod = "fallbackResponse")
    public String login(String username, String password) {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("Không tìm thấy user"));

        if (!passwordEncoder.matches(password, user.getPassword())) {
            throw new RuntimeException("Sai mật khẩu");
        }

        return jwtService.generateToken(user);
    }

    public String fallbackResponse(String username, String password, Exception e) {
        // Có thể in ra log để biết chính xác lỗi gì đã kích hoạt fallback
        System.out.println("Fallback triggered bởi: " + e.getClass().getSimpleName() + " - " + e.getMessage());
        return "Hệ thống đang quá tải hoặc API đối tác đang gặp sự cố. Vui lòng thử lại sau!";
    }
}
