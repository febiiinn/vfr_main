package com.capstone.com.vfr_backend.service;

import java.time.LocalDateTime;
import java.util.Optional;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import com.capstone.com.vfr_backend.config.JwtUtil;
import com.capstone.com.vfr_backend.dto.AuthRequest;
import com.capstone.com.vfr_backend.dto.JwtAuthResponse;
import com.capstone.com.vfr_backend.model.User;
import com.capstone.com.vfr_backend.repository.UserRepository;

@Service
public class AuthService {

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private MessageCentralService messageCentralService;

    @Autowired
    private AuthenticationManager authenticationManager;

    @Autowired
    private JwtUtil jwtUtil;

    @Autowired
    private CustomUserDetailsService userDetailsService;

    public User registerUser(AuthRequest request, String role) throws Exception {
        if (userRepository.findByUsername(request.getUsername()).isPresent()) {
            throw new RuntimeException("Username already exists");
        }
        if (userRepository.findByEmail(request.getEmail()).isPresent()) {
            throw new RuntimeException("Email already exists");
        }
        if (userRepository.findByPhoneNumber(request.getPhoneNumber()).isPresent()) {
            throw new RuntimeException("Phone number already exists");
        }

        User user = new User();
        user.setUsername(request.getUsername());
        user.setPassword(passwordEncoder.encode(request.getPassword()));
        user.setRole(role);
        user.setEmail(request.getEmail());
        user.setPhoneNumber(request.getPhoneNumber());
        user.setCreatedAt(LocalDateTime.now());
        user.setVerified(false);

        return userRepository.save(user);
    }

    public void sendOtp(String phoneNumber) throws Exception {
        messageCentralService.sendOtp(phoneNumber);
        System.out.println("OTP send request completed.");
    }

    public JwtAuthResponse authenticate(AuthRequest request) {
        // Authenticate user
        authenticationManager.authenticate(
            new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword())
        );

        // Load user details
        UserDetails userDetails = userDetailsService.loadUserByUsername(request.getUsername());
        User user = getUserByUsername(request.getUsername());

        // Check if user is verified
        if (!user.isVerified()) {
            throw new RuntimeException("User is not verified. Please complete OTP verification.");
        }

        // Generate JWT token
        String jwtToken = jwtUtil.generateToken(userDetails);

        // Create and return authentication response
        return new JwtAuthResponse(jwtToken, user.getUsername(), user.getRole(), "Authentication successful");
    }

    public User getUserByUsername(String username) {
        return userRepository.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("User not found"));
    }

    public boolean verifyOtpAndActivateUser(String phoneNumber, String otp) throws Exception {
        boolean verified = messageCentralService.verifyOtp(phoneNumber, otp);
        if (verified) {
            Optional<User> userOpt = userRepository.findByPhoneNumber(phoneNumber);
            if (userOpt.isPresent()) {
                User user = userOpt.get();
                user.setVerified(true);
                userRepository.save(user);
                return true;
            }
        }
        return false;
    }
}