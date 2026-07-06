package com.krakedev.jwt.controllers;

import com.auth0.jwt.interfaces.DecodedJWT;
import com.krakedev.jwt.entidades.Usuario;
import com.krakedev.jwt.services.UsuarioService;
import com.krakedev.jwt.utils.JwtUtil;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final UsuarioService usuarioService;

    public AuthController(UsuarioService usuarioService) {
        this.usuarioService = usuarioService;
    }

    // Hito 1: Registro — Hito 2: contraseña hasheada en el servicio
    @PostMapping("/registrar")
    public ResponseEntity<?> registrar(@RequestBody Usuario usuario) {
        try {
            Usuario registrado = usuarioService.registrar(usuario);
            return ResponseEntity.ok(Map.of(
                    "mensaje", "Usuario registrado exitosamente",
                    "username", registrado.getUsername(),
                    "rol", registrado.getRol()
            ));
        } catch (Exception e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        }
    }

    // Hito 1: Login — Hito 3: retorna token JWT firmado
    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody Map<String, String> credenciales) {
        try {
            Usuario usuario = usuarioService.login(
                    credenciales.get("username"),
                    credenciales.get("password")
            );
            String token = JwtUtil.generarToken(usuario.getUsername(), usuario.getRol());
            return ResponseEntity.ok(Map.of(
                    "token", token,
                    "tipo", "Bearer",
                    "username", usuario.getUsername(),
                    "rol", usuario.getRol()
            ));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("error", e.getMessage()));
        }
    }

    // Hito 4: Endpoint protegido — valida JWT manualmente desde cabecera Authorization
    @GetMapping("/perfil")
    public ResponseEntity<?> perfil(@RequestHeader("Authorization") String authHeader) {
        try {
            if (authHeader == null || !authHeader.startsWith("Bearer ")) {
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                        .body(Map.of("error", "Token no proporcionado o formato incorrecto"));
            }

            String token = authHeader.substring(7);
            DecodedJWT jwt = JwtUtil.verificarToken(token);

            String username = jwt.getSubject();
            String rol = jwt.getClaim("rol").asString();

            String saludo = "ADMIN".equals(rol)
                    ? "Bienvenido, Voluntario " + username + ". Tienes acceso administrativo al refugio."
                    : "Bienvenido, Adoptante " + username + ". Puedes ver las mascotas disponibles.";

            return ResponseEntity.ok(Map.of(
                    "mensaje", saludo,
                    "username", username,
                    "rol", rol
            ));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("error", "Token inválido o expirado: " + e.getMessage()));
        }
    }
}
