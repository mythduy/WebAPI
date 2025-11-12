package com.proj.webprojrct.auth.dto.response;

import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.*;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class UserDTO {
    
    @JsonProperty("id")
    private Long id;
    
    @JsonProperty("full_name")
    private String fullName;
    
    @JsonProperty("phone")
    private String phone;
    
    @JsonProperty("email")
    private String email;
    
    @JsonProperty("avatar_url")
    private String avatarUrl;
    
    @JsonProperty("role")
    private String role;
    
    @JsonProperty("is_active")
    private Boolean isActive;
    
    @JsonProperty("verify_email")
    private Boolean verifyEmail;
    
    @JsonProperty("verify_phone")
    private Boolean verifyPhone;
}
