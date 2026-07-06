package com.krakedev.jwt.utils;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.DecodedJWT;

import java.util.Date;

public class JwtUtil {

    private static final String SECRET = "patitas-al-rescate-secret-key-refugio-2024";
    private static final long EXPIRACION_MS = 30L * 60 * 1000; // 30 minutos

    public static String generarToken(String username, String rol) {
        return JWT.create()
                .withSubject(username)
                .withClaim("rol", rol)
                .withIssuedAt(new Date())
                .withExpiresAt(new Date(System.currentTimeMillis() + EXPIRACION_MS))
                .sign(Algorithm.HMAC256(SECRET));
    }

    public static DecodedJWT verificarToken(String token) {
        return JWT.require(Algorithm.HMAC256(SECRET))
                .build()
                .verify(token);
    }
}
