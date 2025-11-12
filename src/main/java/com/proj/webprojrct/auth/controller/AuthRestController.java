package com.proj.webprojrct.auth.controller;

import com.proj.webprojrct.auth.dto.request.LoginRequest;
import com.proj.webprojrct.auth.dto.request.RegisterRequest;
import com.proj.webprojrct.auth.dto.response.LoginResponseDTO;
import com.proj.webprojrct.auth.dto.response.UserDTO;
import com.proj.webprojrct.auth.service.AuthService;
import com.proj.webprojrct.common.config.security.CustomUserDetails;
import com.proj.webprojrct.common.config.security.JwtUtil;
import com.proj.webprojrct.user.entity.User;

import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthRestController {

    private final AuthService authService;
    private final JwtUtil jwtUtil;

    /**
     * Login endpoint for mobile app
     * POST /api/auth/login
     */
    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequest loginRequest) {
        try {
            // Validate input
            if (loginRequest.getPhone() == null || loginRequest.getPhone().trim().isEmpty()) {
                return ResponseEntity.badRequest().body(createErrorResponse("Số điện thoại không được để trống"));
            }
            if (loginRequest.getPassword() == null || loginRequest.getPassword().trim().isEmpty()) {
                return ResponseEntity.badRequest().body(createErrorResponse("Mật khẩu không được để trống"));
            }

            // Authenticate user
            User user = authService.authenticate(loginRequest.getPhone(), loginRequest.getPassword());
            
            if (user == null) {
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                        .body(createErrorResponse("Số điện thoại hoặc mật khẩu không đúng"));
            }

            // Check if account is active
            if (!user.getIsActive()) {
                return ResponseEntity.status(HttpStatus.FORBIDDEN)
                        .body(createErrorResponse("Tài khoản đã bị khóa"));
            }

            // Generate tokens
            String accessToken = authService.generateAccessToken(user);
            UserDetails userDetails = new CustomUserDetails(user);
            String refreshToken = jwtUtil.generateRefreshToken(userDetails);

            // Save refresh token
            authService.saveRefreshToken(user.getPhone(), refreshToken);

            // Build response DTO
            UserDTO userDTO = mapUserToDTO(user);
            LoginResponseDTO response = LoginResponseDTO.builder()
                    .accessToken(accessToken)
                    .refreshToken(refreshToken)
                    .user(userDTO)
                    .build();

            return ResponseEntity.ok(response);

        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(createErrorResponse("Đã xảy ra lỗi: " + e.getMessage()));
        }
    }

    /**
     * Register endpoint for mobile app
     * POST /api/auth/register
     */
    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody RegisterRequest registerRequest) {
        try {
            // Validate input
            if (registerRequest.getPhone() == null || registerRequest.getPhone().trim().isEmpty()) {
                return ResponseEntity.badRequest().body(createErrorResponse("Số điện thoại không được để trống"));
            }
            if (registerRequest.getPassword() == null || registerRequest.getPassword().trim().isEmpty()) {
                return ResponseEntity.badRequest().body(createErrorResponse("Mật khẩu không được để trống"));
            }
            if (registerRequest.getFullName() == null || registerRequest.getFullName().trim().isEmpty()) {
                return ResponseEntity.badRequest().body(createErrorResponse("Họ tên không được để trống"));
            }

            // Register user
            User newUser = authService.registerUser(registerRequest);

            // Generate tokens
            String accessToken = authService.generateAccessToken(newUser);
            UserDetails userDetails = new CustomUserDetails(newUser);
            String refreshToken = jwtUtil.generateRefreshToken(userDetails);

            // Save refresh token
            authService.saveRefreshToken(newUser.getPhone(), refreshToken);

            // Build response DTO
            UserDTO userDTO = mapUserToDTO(newUser);
            LoginResponseDTO response = LoginResponseDTO.builder()
                    .accessToken(accessToken)
                    .refreshToken(refreshToken)
                    .user(userDTO)
                    .build();

            return ResponseEntity.status(HttpStatus.CREATED).body(response);

        } catch (RuntimeException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(createErrorResponse(e.getMessage()));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(createErrorResponse("Đã xảy ra lỗi: " + e.getMessage()));
        }
    }

    /**
     * Refresh token endpoint
     * POST /api/auth/refresh
     */
    @PostMapping("/refresh")
    public ResponseEntity<?> refreshToken(@RequestHeader("Authorization") String authHeader) {
        try {
            if (authHeader == null || !authHeader.startsWith("Bearer ")) {
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                        .body(createErrorResponse("Token không hợp lệ"));
            }

            String refreshToken = authHeader.substring(7);
            
            // Validate and get user from refresh token
            User user = authService.handleRefreshToken(refreshToken);
            
            // Generate new access token
            String newAccessToken = authService.generateAccessToken(user);

            Map<String, Object> response = new HashMap<>();
            response.put("accessToken", newAccessToken);
            response.put("message", "Token đã được làm mới");

            return ResponseEntity.ok(response);

        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(createErrorResponse("Refresh token không hợp lệ hoặc đã hết hạn"));
        }
    }

    /**
     * Helper method to map User entity to UserDTO
     */
    private UserDTO mapUserToDTO(User user) {
        return UserDTO.builder()
                .id(user.getId())
                .fullName(user.getFullName())
                .phone(user.getPhone())
                .email(user.getEmail())
                .avatarUrl(user.getAvatarUrl())
                .role(user.getRole() != null ? user.getRole().name() : null)
                .isActive(user.getIsActive())
                .verifyEmail(user.getVerifyEmail())
                .verifyPhone(user.getVerifyPhone())
                .build();
    }

    /**
     * Helper method to create error response
     */
    private Map<String, Object> createErrorResponse(String message) {
        Map<String, Object> error = new HashMap<>();
        error.put("success", false);
        error.put("message", message);
        return error;
    }
}
