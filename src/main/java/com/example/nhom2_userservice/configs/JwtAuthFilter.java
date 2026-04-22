package com.example.nhom2_userservice.configs;

import com.example.nhom2_userservice.services.JwtService;
import com.nimbusds.jwt.JWTClaimsSet;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.ArrayList;

@Component
public class JwtAuthFilter extends OncePerRequestFilter {

    @Autowired
    private JwtService jwtService;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        // 1. Lấy chuỗi Authorization từ Header
        String authHeader = request.getHeader("Authorization");

        // 2. Kiểm tra xem header có tồn tại và bắt đầu bằng "Bearer " không
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            String token = authHeader.substring(7); // Cắt bỏ chữ "Bearer " để lấy đúng token

            // 3. Xác thực token
            JWTClaimsSet claims = jwtService.validateTokenAndGetClaims(token);

            if (claims != null && SecurityContextHolder.getContext().getAuthentication() == null) {
                // Lấy username từ token
                String username = claims.getSubject();

                // 4. Báo cho Spring Security biết user này là ai và đã xác thực thành công
                // (Bạn có thể nạp thêm Role/Quyền hạn vào mảng ArrayList ở tham số thứ 3 nếu cần)
                UsernamePasswordAuthenticationToken authentication =
                        new UsernamePasswordAuthenticationToken(username, null, new ArrayList<>());

                SecurityContextHolder.getContext().setAuthentication(authentication);
            }
        }

        // Cho phép request đi tiếp tới Controller
        filterChain.doFilter(request, response);
    }
}