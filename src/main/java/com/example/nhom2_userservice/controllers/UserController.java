package com.example.nhom2_userservice.controllers;

import com.example.nhom2_userservice.entities.User;
import com.example.nhom2_userservice.repositories.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import java.security.Principal;
import java.util.Map;

@RestController
@RequestMapping("/api/users")
public class UserController {
    @Autowired
    private UserRepository userRepository;

    @GetMapping("/me")
    public ResponseEntity<?> getCurrentUser(Principal principal) {
        // principal.getName() chính là username mà ta đã set ở Bước 2
        String username = principal.getName();

        // Tìm user trong database
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("Không tìm thấy người dùng"));

        // TRỌNG TÂM SYSTEM DESIGN: KHÔNG BAO GIỜ TRẢ VỀ ENTITY CHỨA PASSWORD HASH
        // Ở thực tế bạn nên tạo 1 class UserResponseDTO. Ở đây mình dùng Map cho nhanh.
        return ResponseEntity.ok(Map.of(
                "id", user.getId(),
                "username", user.getUsername()
        ));
    }
}