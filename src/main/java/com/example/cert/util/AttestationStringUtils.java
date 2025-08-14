package com.example.cert.util;

import com.example.cert.attestation.AuthorizationList;

/**
 * Utility class for converting attestation values to human-readable strings
 */
public class AttestationStringUtils {
    
    /**
     * Convert algorithm integer to human-readable string
     */
    public static String algorithmToString(Integer algorithm) {
        if (algorithm == null) return null;
        
        switch (algorithm) {
            case AuthorizationList.KM_ALGORITHM_RSA:
                return "RSA";
            case AuthorizationList.KM_ALGORITHM_EC:
                return "ECDSA";
            case AuthorizationList.KM_ALGORITHM_AES:
                return "AES";
            case AuthorizationList.KM_ALGORITHM_3DES:
                return "3DES";
            case AuthorizationList.KM_ALGORITHM_HMAC:
                return "HMAC";
            default:
                return "Unknown(" + algorithm + ")";
        }
    }
    
    /**
     * Convert EC curve integer to human-readable string
     */
    public static String ecCurveToString(Integer ecCurve) {
        if (ecCurve == null) return null;
        
        switch (ecCurve) {
            case AuthorizationList.KM_EC_CURVE_P224:
                return "P-224";
            case AuthorizationList.KM_EC_CURVE_P256:
                return "P-256";
            case AuthorizationList.KM_EC_CURVE_P384:
                return "P-384";
            case AuthorizationList.KM_EC_CURVE_P521:
                return "P-521";
            case AuthorizationList.KM_EC_CURVE_25519:
                return "Curve25519";
            default:
                return "Unknown(" + ecCurve + ")";
        }
    }
}
