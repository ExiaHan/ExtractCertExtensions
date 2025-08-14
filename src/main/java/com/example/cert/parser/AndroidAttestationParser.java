package com.example.cert.parser;

import com.example.cert.model.*;
import com.example.cert.attestation.AttestationApplicationId;
import com.example.cert.attestation.AuthorizationList;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.x509.Extension;

import java.io.IOException;
import java.security.cert.CertificateParsingException;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.Set;

/**
 * Parser for Android Attestation Extensions based on ASN.1 schema
 */
public class AndroidAttestationParser {
    
    // Android Attestation Extension OID: 1.3.6.1.4.1.11129.2.1.17
    public static final String ANDROID_ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17";

    /**
     * Parse Android Attestation Extension from a certificate extension
     */
    public static KeyDescription parseAttestationExtension(Extension extension) throws IOException, CertificateParsingException {
        return parseAttestationExtension(extension, false);
    }

    /**
     * Parse Android Attestation Extension from a certificate extension with debug option
     */
    public static KeyDescription parseAttestationExtension(Extension extension, boolean debug) throws IOException, CertificateParsingException {
        if (!ANDROID_ATTESTATION_OID.equals(extension.getExtnId().getId())) {
            throw new IllegalArgumentException("Extension is not an Android Attestation Extension");
        }

        if (debug) {
            System.out.println("[DEBUG] Parsing Android Attestation Extension");
        }

        ASN1OctetString octetString = extension.getExtnValue();
        if (debug) {
            System.out.println("[DEBUG] Outer OCTET STRING length: " + octetString.getOctets().length + " bytes");
        }
        
        // The extension value is double-encoded as an OCTET STRING
        ASN1Primitive inner = ASN1Primitive.fromByteArray(octetString.getOctets());
        
        if (debug) {
            System.out.println("[DEBUG] Inner ASN.1 type: " + inner.getClass().getSimpleName());
        }
        
        ASN1Sequence sequence;
        if (inner instanceof ASN1OctetString) {
            // Double-encoded case: parse the inner OCTET STRING
            if (debug) {
                System.out.println("[DEBUG] Double-encoded OCTET STRING detected");
            }
            sequence = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(((ASN1OctetString) inner).getOctets()));
        } else if (inner instanceof ASN1Sequence) {
            // Direct sequence case
            if (debug) {
                System.out.println("[DEBUG] Direct ASN.1 SEQUENCE detected");
            }
            sequence = (ASN1Sequence) inner;
        } else {
            throw new IllegalArgumentException("Unexpected ASN.1 structure in Android Attestation Extension: " + inner.getClass());
        }
        
        if (debug) {
            System.out.println("[DEBUG] KeyDescription sequence has " + sequence.size() + " elements");
        }
        
        return parseKeyDescription(sequence, debug);
    }

    /**
     * Parse KeyDescription from ASN.1 sequence
     */
    public static KeyDescription parseKeyDescription(ASN1Sequence sequence) throws IOException, CertificateParsingException {
        return parseKeyDescription(sequence, false);
    }

    /**
     * Parse KeyDescription from ASN.1 sequence with debug option
     */
    public static KeyDescription parseKeyDescription(ASN1Sequence sequence, boolean debug) throws IOException, CertificateParsingException {
        KeyDescription keyDesc = new KeyDescription();
        
        if (sequence.size() < 8) {
            throw new IllegalArgumentException("Invalid KeyDescription sequence length: " + sequence.size());
        }

        if (debug) {
            System.out.println("[DEBUG] Parsing KeyDescription fields:");
        }

        // Parse attestationVersion (tag 400)
        ASN1Encodable attestationVersionObj = sequence.getObjectAt(0);
        if (attestationVersionObj instanceof ASN1Integer) {
            int version = ((ASN1Integer) attestationVersionObj).getValue().intValue();
            keyDesc.setAttestationVersion(version);
            if (debug) {
                System.out.println("[DEBUG]   attestationVersion: " + version);
            }
        } else if (debug) {
            System.out.println("[DEBUG]   attestationVersion: null or invalid type: " + 
                (attestationVersionObj != null ? attestationVersionObj.getClass().getSimpleName() : "null"));
        }

        // Parse attestationSecurityLevel
        ASN1Encodable attestationSecLevelObj = sequence.getObjectAt(1);
        if (attestationSecLevelObj instanceof ASN1Enumerated) {
            int level = ((ASN1Enumerated) attestationSecLevelObj).getValue().intValue();
            keyDesc.setAttestationSecurityLevel(SecurityLevel.fromValue(level));
            if (debug) {
                System.out.println("[DEBUG]   attestationSecurityLevel: " + level + " (" + SecurityLevel.fromValue(level) + ")");
            }
        } else if (debug) {
            System.out.println("[DEBUG]   attestationSecurityLevel: null or invalid type: " + 
                (attestationSecLevelObj != null ? attestationSecLevelObj.getClass().getSimpleName() : "null"));
        }

        // Parse keyMintVersion
        ASN1Encodable keyMintVersionObj = sequence.getObjectAt(2);
        if (keyMintVersionObj instanceof ASN1Integer) {
            int version = ((ASN1Integer) keyMintVersionObj).getValue().intValue();
            keyDesc.setKeyMintVersion(version);
            if (debug) {
                System.out.println("[DEBUG]   keyMintVersion: " + version);
            }
        } else if (debug) {
            System.out.println("[DEBUG]   keyMintVersion: null or invalid type: " + 
                (keyMintVersionObj != null ? keyMintVersionObj.getClass().getSimpleName() : "null"));
        }

        // Parse keyMintSecurityLevel
        ASN1Encodable keyMintSecLevelObj = sequence.getObjectAt(3);
        if (keyMintSecLevelObj instanceof ASN1Enumerated) {
            int level = ((ASN1Enumerated) keyMintSecLevelObj).getValue().intValue();
            keyDesc.setKeyMintSecurityLevel(SecurityLevel.fromValue(level));
            if (debug) {
                System.out.println("[DEBUG]   keyMintSecurityLevel: " + level + " (" + SecurityLevel.fromValue(level) + ")");
            }
        } else if (debug) {
            System.out.println("[DEBUG]   keyMintSecurityLevel: null or invalid type: " + 
                (keyMintSecLevelObj != null ? keyMintSecLevelObj.getClass().getSimpleName() : "null"));
        }

        // Parse attestationChallenge
        ASN1Encodable challengeObj = sequence.getObjectAt(4);
        if (challengeObj instanceof ASN1OctetString) {
            byte[] challenge = ((ASN1OctetString) challengeObj).getOctets();
            keyDesc.setAttestationChallenge(challenge);
            if (debug) {
                System.out.println("[DEBUG]   attestationChallenge: " + challenge.length + " bytes");
            }
        } else if (debug) {
            System.out.println("[DEBUG]   attestationChallenge: null or invalid type: " + 
                (challengeObj != null ? challengeObj.getClass().getSimpleName() : "null"));
        }

        // Parse uniqueId
        ASN1Encodable uniqueIdObj = sequence.getObjectAt(5);
        if (uniqueIdObj instanceof ASN1OctetString) {
            byte[] uniqueId = ((ASN1OctetString) uniqueIdObj).getOctets();
            keyDesc.setUniqueId(uniqueId);
            if (debug) {
                System.out.println("[DEBUG]   uniqueId: " + uniqueId.length + " bytes");
            }
        } else if (debug) {
            System.out.println("[DEBUG]   uniqueId: null or invalid type: " + 
                (uniqueIdObj != null ? uniqueIdObj.getClass().getSimpleName() : "null"));
        }

        // Parse softwareEnforced
        ASN1Encodable softwareObj = sequence.getObjectAt(6);
        if (softwareObj instanceof ASN1Sequence) {
            if (debug) {
                System.out.println("[DEBUG]   softwareEnforced: ASN1Sequence with " + ((ASN1Sequence) softwareObj).size() + " elements");
            }
            keyDesc.setSoftwareEnforced(parseAuthorizationList((ASN1Sequence) softwareObj));
        } else if (debug) {
            System.out.println("[DEBUG]   softwareEnforced: null or invalid type: " + 
                (softwareObj != null ? softwareObj.getClass().getSimpleName() : "null"));
        }

        // Parse hardwareEnforced
        ASN1Encodable hardwareObj = sequence.getObjectAt(7);
        if (hardwareObj instanceof ASN1Sequence) {
            if (debug) {
                System.out.println("[DEBUG]   hardwareEnforced: ASN1Sequence with " + ((ASN1Sequence) hardwareObj).size() + " elements");
            }
            keyDesc.setHardwareEnforced(parseAuthorizationList((ASN1Sequence) hardwareObj));
        } else if (debug) {
            System.out.println("[DEBUG]   hardwareEnforced: null or invalid type: " + 
                (hardwareObj != null ? hardwareObj.getClass().getSimpleName() : "null"));
        }

        return keyDesc;
    }

    /**
     * Parse ASN.1 sequence into AuthorizationList
     */
    private static AuthorizationList parseAuthorizationList(ASN1Sequence sequence) throws CertificateParsingException {
        return new AuthorizationList(sequence);
    }
}
