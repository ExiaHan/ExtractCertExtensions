package com.example.cert.util;

import java.util.Base64;

/**
 * Stub implementation of Android Base64 for compilation
 */
public class AndroidBase64 {
    public static final int DEFAULT = 0;
    public static final int NO_PADDING = 1;
    public static final int NO_WRAP = 2;
    public static final int CRLF = 4;
    public static final int URL_SAFE = 8;
    public static final int NO_CLOSE = 16;
    
    public static String encodeToString(byte[] input, int flags) {
        // Simple implementation using Java's Base64
        if ((flags & URL_SAFE) != 0) {
            return Base64.getUrlEncoder().encodeToString(input);
        } else {
            return Base64.getEncoder().encodeToString(input);
        }
    }
    
    public static byte[] encode(byte[] input, int flags) {
        return encodeToString(input, flags).getBytes();
    }
    
    public static byte[] decode(String str, int flags) {
        if ((flags & URL_SAFE) != 0) {
            return Base64.getUrlDecoder().decode(str);
        } else {
            return Base64.getDecoder().decode(str);
        }
    }
    
    public static byte[] decode(byte[] input, int flags) {
        return decode(new String(input), flags);
    }
}
