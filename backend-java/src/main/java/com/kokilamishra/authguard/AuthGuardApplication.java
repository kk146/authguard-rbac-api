package com.kokilamishra.authguard;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.*;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@SpringBootApplication
@RestController
@RequestMapping("/api/auth")
@CrossOrigin(origins = "*")
public class AuthGuardApplication {
    private static final Map<String, Set<String>> ROLE_PERMS = Map.of(
        "admin", Set.of("read", "write", "delete", "manage_users"),
        "editor", Set.of("read", "write"),
        "viewer", Set.of("read")
    );
    private final Map<String, String> sessions = new ConcurrentHashMap<>();
    private final List<Map<String, Object>> audit = Collections.synchronizedList(new ArrayList<>());

    public static void main(String[] args) {
        SpringApplication.run(AuthGuardApplication.class, args);
    }

    @PostMapping("/login")
    public Map<String, Object> login(@RequestBody Map<String, String> body) throws Exception {
        String user = body.getOrDefault("username", "demo");
        String role = body.getOrDefault("role", "viewer").toLowerCase();
        if (!ROLE_PERMS.containsKey(role)) role = "viewer";
        String token = sha256(user + ":" + role + ":" + UUID.randomUUID());
        sessions.put(token, role);
        audit.add(Map.of("event", "LOGIN", "user", user, "role", role, "at", Instant.now().toString()));
        return Map.of("token", token, "user", user, "role", role, "permissions", ROLE_PERMS.get(role));
    }

    @PostMapping("/rotate")
    public Map<String, Object> rotate(@RequestHeader("Authorization") String auth) throws Exception {
        String oldToken = auth.replace("Bearer ", "").trim();
        String role = sessions.remove(oldToken);
        if (role == null) throw new NoSuchElementException("Invalid session token");
        String next = sha256(role + ":" + UUID.randomUUID());
        sessions.put(next, role);
        audit.add(Map.of("event", "ROTATE_TOKEN", "role", role, "at", Instant.now().toString()));
        return Map.of("token", next, "role", role);
    }

    @GetMapping("/check")
    public Map<String, Object> check(@RequestHeader("Authorization") String auth, @RequestParam String permission) {
        String token = auth.replace("Bearer ", "").trim();
        String role = sessions.getOrDefault(token, "");
        boolean allowed = ROLE_PERMS.getOrDefault(role, Set.of()).contains(permission);
        return Map.of("allowed", allowed, "role", role, "permission", permission);
    }

    @GetMapping("/audit")
    public List<Map<String, Object>> auditLog() { return audit; }

    private static String sha256(String input) throws Exception {
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
    }
}
