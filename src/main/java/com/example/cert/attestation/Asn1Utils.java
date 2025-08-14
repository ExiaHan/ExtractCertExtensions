package com.example.cert.attestation;

import org.bouncycastle.asn1.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateParsingException;
import java.util.*;

/**
 * Utility methods for ASN.1 parsing
 */
public class Asn1Utils {
    
    public static byte[] getByteArrayFromAsn1(ASN1Encodable encodable) throws CertificateParsingException {
        if (encodable instanceof ASN1OctetString) {
            return ((ASN1OctetString) encodable).getOctets();
        }
        
        // Try to get the primitive and check if it's an octet string
        try {
            ASN1Primitive primitive = encodable.toASN1Primitive();
            if (primitive instanceof ASN1OctetString) {
                return ((ASN1OctetString) primitive).getOctets();
            }
        } catch (Exception e) {
            throw new CertificateParsingException("Failed to parse ASN1 as byte array: " + e.getMessage());
        }
        
        throw new CertificateParsingException(
                "Expected octet string, found " + encodable.getClass().getName());
    }
    
    public static Integer getIntegerFromAsn1(ASN1Primitive primitive) {
        if (primitive == null) return null;
        if (primitive instanceof ASN1Integer) {
            return ((ASN1Integer) primitive).getValue().intValue();
        }
        if (primitive instanceof ASN1Enumerated) {
            return ((ASN1Enumerated) primitive).getValue().intValue();
        }
        return null;
    }
    
    public static Long getLongFromAsn1(ASN1Primitive primitive) {
        if (primitive == null) return null;
        if (primitive instanceof ASN1Integer) {
            return ((ASN1Integer) primitive).getValue().longValue();
        }
        return null;
    }
    
    public static Date getDateFromAsn1(ASN1Primitive primitive) {
        if (primitive == null) return null;
        if (primitive instanceof ASN1GeneralizedTime) {
            try {
                return ((ASN1GeneralizedTime) primitive).getDate();
            } catch (Exception e) {
                return null;
            }
        }
        if (primitive instanceof ASN1UTCTime) {
            try {
                return ((ASN1UTCTime) primitive).getDate();
            } catch (Exception e) {
                return null;
            }
        }
        // Try to parse as integer (Unix timestamp in milliseconds)
        if (primitive instanceof ASN1Integer) {
            long timestamp = ((ASN1Integer) primitive).getValue().longValue();
            return new Date(timestamp);
        }
        return null;
    }
    
    public static String getStringFromAsn1OctetStreamAssumingUTF8(ASN1Primitive primitive) {
        if (primitive == null) return null;
        if (primitive instanceof ASN1OctetString) {
            byte[] bytes = ((ASN1OctetString) primitive).getOctets();
            return new String(bytes, StandardCharsets.UTF_8);
        }
        if (primitive instanceof ASN1UTF8String) {
            return ((ASN1UTF8String) primitive).getString();
        }
        if (primitive instanceof ASN1PrintableString) {
            return ((ASN1PrintableString) primitive).getString();
        }
        return null;
    }
    
    public static Set<Integer> getIntegersFromAsn1Set(ASN1Primitive primitive) {
        if (primitive == null) return new HashSet<>();
        if (primitive instanceof ASN1Set) {
            ASN1Set set = (ASN1Set) primitive;
            Set<Integer> result = new HashSet<>();
            for (int i = 0; i < set.size(); i++) {
                ASN1Encodable element = set.getObjectAt(i);
                if (element instanceof ASN1Integer) {
                    result.add(((ASN1Integer) element).getValue().intValue());
                }
            }
            return result;
        }
        return new HashSet<>();
    }
    
    public static ASN1Encodable getAsn1EncodableFromBytes(byte[] bytes) {
        if (bytes == null) return null;
        try {
            return ASN1Primitive.fromByteArray(bytes);
        } catch (IOException e) {
            return null;
        }
    }
    
    // Overloaded version for ASN1Encodable (used by AOSP RootOfTrust)
    public static Integer getIntegerFromAsn1(ASN1Encodable encodable) throws CertificateParsingException {
        if (encodable == null) {
            return null;
        }
        
        try {
            ASN1Primitive primitive = encodable.toASN1Primitive();
            Integer result = getIntegerFromAsn1(primitive);
            if (result == null) {
                // If we can't parse as integer, try to handle different types
                if (primitive instanceof ASN1Enumerated) {
                    return ((ASN1Enumerated) primitive).getValue().intValue();
                }
                if (primitive instanceof ASN1Boolean) {
                    return ((ASN1Boolean) primitive).isTrue() ? 1 : 0;
                }
                // Try to parse the object as bytes and then integer
                if (primitive instanceof ASN1OctetString) {
                    byte[] bytes = ((ASN1OctetString) primitive).getOctets();
                    if (bytes.length <= 4) {
                        int value = 0;
                        for (byte b : bytes) {
                            value = (value << 8) | (b & 0xFF);
                        }
                        return value;
                    }
                }
            }
            return result;
        } catch (Exception e) {
            throw new CertificateParsingException("Failed to parse ASN1 as integer: " + e.getMessage());
        }
    }
    
    public static Boolean getBooleanFromAsn1(ASN1Encodable encodable) throws CertificateParsingException {
        try {
            ASN1Primitive primitive = encodable.toASN1Primitive();
            if (primitive instanceof ASN1Boolean) {
                return ((ASN1Boolean) primitive).isTrue();
            }
        } catch (Exception e) {
            throw new CertificateParsingException("Failed to parse ASN1 as boolean: " + e.getMessage());
        }
        
        throw new CertificateParsingException(
                "Expected boolean, found " + encodable.getClass().getName());
    }
    
    public static ASN1Sequence getAsn1SequenceFromBytes(byte[] bytes) throws CertificateParsingException {
        try {
            ASN1Encodable asn1 = getAsn1EncodableFromBytes(bytes);
            ASN1Primitive primitive = asn1.toASN1Primitive();
            if (primitive instanceof ASN1Sequence) {
                return (ASN1Sequence) primitive;
            }
        } catch (Exception e) {
            throw new CertificateParsingException("Failed to parse ASN1 as sequence: " + e.getMessage());
        }
        
        throw new CertificateParsingException("Expected ASN1 sequence");
    }
    
    public static String getStringFromASN1PrintableString(ASN1Primitive primitive) throws CertificateParsingException {
        try {
            if (primitive instanceof ASN1String) {
                return ((ASN1String) primitive).getString();
            }
        } catch (Exception e) {
            throw new CertificateParsingException("Failed to parse ASN1 as string: " + e.getMessage());
        }
        
        throw new CertificateParsingException(
                "Expected ASN1 string, found " + primitive.getClass().getName());
    }
}
