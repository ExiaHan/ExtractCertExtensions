package com.example.cert.parser;

import com.example.cert.model.ProvisioningInfo;
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import com.fasterxml.jackson.dataformat.cbor.CBORParser;
import com.fasterxml.jackson.core.JsonToken;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.x509.Extension;

import java.io.IOException;

/**
 * Parser for Provisioning Information Extension based on CBOR schema
 */
public class ProvisioningInfoParser {
    
    // Provisioning Information Extension OID: 1.3.6.1.4.1.11129.2.1.30
    public static final String PROVISIONING_INFO_OID = "1.3.6.1.4.1.11129.2.1.30";

    // CBOR map keys
    private static final int KEY_CERTIFICATES_ISSUED = 1;
    private static final int KEY_ISSUER_NAME = 3;  // Appears to be issuer name like "Google" (not attested entity)
    private static final int KEY_VALIDATED_ATTESTED_ENTITY = 4;  // Device type like STRONG_BOX/TEE

    /**
     * Parse Provisioning Information Extension from a certificate extension
     */
    public static ProvisioningInfo parseProvisioningInfoExtension(Extension extension) throws IOException {
        return parseProvisioningInfoExtension(extension, false);
    }

    /**
     * Parse Provisioning Information Extension from a certificate extension with debug option
     */
    public static ProvisioningInfo parseProvisioningInfoExtension(Extension extension, boolean debug) throws IOException {
        if (!PROVISIONING_INFO_OID.equals(extension.getExtnId().getId())) {
            throw new IllegalArgumentException("Extension is not a Provisioning Information Extension");
        }

        if (debug) {
            System.out.println("[DEBUG] Parsing Provisioning Information Extension");
        }

        ASN1OctetString octetString = extension.getExtnValue();
        if (debug) {
            System.out.println("[DEBUG] Outer OCTET STRING length: " + octetString.getOctets().length + " bytes");
        }
        
        // The extension value may be double-encoded as an OCTET STRING
        ASN1Primitive inner = ASN1Primitive.fromByteArray(octetString.getOctets());
        
        if (debug) {
            System.out.println("[DEBUG] Inner ASN.1 type: " + inner.getClass().getSimpleName());
        }
        
        byte[] cborData;
        if (inner instanceof ASN1OctetString) {
            // Double-encoded case: parse the inner OCTET STRING
            if (debug) {
                System.out.println("[DEBUG] Double-encoded OCTET STRING detected");
            }
            cborData = ((ASN1OctetString) inner).getOctets();
        } else {
            // Direct case
            if (debug) {
                System.out.println("[DEBUG] Direct CBOR data detected");
            }
            cborData = octetString.getOctets();
        }
        
        if (debug) {
            System.out.println("[DEBUG] CBOR data length: " + cborData.length + " bytes");
        }
        
        return parseCborProvisioningInfo(cborData, debug);
    }

    /**
     * Parse Provisioning Information from CBOR data with debug option
     */
    private static ProvisioningInfo parseCborProvisioningInfo(byte[] cborData, boolean debug) throws IOException {
        // Use the raw parser which handles integer keys better
        return parseProvisioningInfoRaw(cborData, debug);
    }

    /**
     * Parse Provisioning Information using raw CBOR parser with better integer key handling
     */
    public static ProvisioningInfo parseProvisioningInfoRaw(byte[] cborData) throws IOException {
        return parseProvisioningInfoRaw(cborData, false);
    }

    /**
     * Parse Provisioning Information using raw CBOR parser with better integer key handling and debug option
     */
    public static ProvisioningInfo parseProvisioningInfoRaw(byte[] cborData, boolean debug) throws IOException {
        CBORFactory factory = new CBORFactory();
        ProvisioningInfo provisioningInfo = new ProvisioningInfo();
        
        if (debug) {
            System.out.println("[DEBUG] Parsing CBOR Provisioning Information");
        }
        
        try (CBORParser parser = factory.createParser(cborData)) {
            // Expect a CBOR map
            if (parser.nextToken() != JsonToken.START_OBJECT) {
                throw new IOException("Expected CBOR map for Provisioning Information");
            }
            
            if (debug) {
                System.out.println("[DEBUG] Found CBOR map, parsing fields:");
            }
            
            while (parser.nextToken() != JsonToken.END_OBJECT) {
                if (parser.getCurrentToken() == JsonToken.FIELD_NAME) {
                    // Try to get the field as an integer key
                    String fieldName = parser.getCurrentName();
                    int key;
                    
                    try {
                        key = Integer.parseInt(fieldName);
                    } catch (NumberFormatException e) {
                        // Skip non-numeric field names
                        if (debug) {
                            System.out.println("[DEBUG]   Skipping non-numeric field: " + fieldName);
                        }
                        parser.nextToken();
                        parser.skipChildren();
                        continue;
                    }
                    
                    parser.nextToken(); // Move to value
                    
                    if (debug) {
                        System.out.println("[DEBUG]   Key: " + key + ", Token: " + parser.getCurrentToken());
                    }
                    
                    switch (key) {
                        case KEY_CERTIFICATES_ISSUED:
                            if (parser.getCurrentToken() == JsonToken.VALUE_NUMBER_INT) {
                                int certificatesIssued = parser.getIntValue();
                                provisioningInfo.setCertificatesIssued(certificatesIssued);
                                if (debug) {
                                    System.out.println("[DEBUG]     certificatesIssued: " + certificatesIssued);
                                }
                            } else if (debug) {
                                System.out.println("[DEBUG]     certificatesIssued: expected integer, got " + parser.getCurrentToken());
                            }
                            break;
                            
                        case KEY_ISSUER_NAME:
                            if (parser.getCurrentToken() == JsonToken.VALUE_STRING) {
                                String issuerName = parser.getValueAsString();
                                provisioningInfo.setIssuerName(issuerName);
                                if (debug) {
                                    System.out.println("[DEBUG]     issuerName: \"" + issuerName + "\"");
                                }
                            } else if (debug) {
                                System.out.println("[DEBUG]     issuerName: expected string, got " + parser.getCurrentToken());
                            }
                            break;
                            
                        case KEY_VALIDATED_ATTESTED_ENTITY:
                            if (parser.getCurrentToken() == JsonToken.VALUE_STRING) {
                                String validatedAttestedEntity = parser.getValueAsString();
                                provisioningInfo.setValidatedAttestedEntity(validatedAttestedEntity);
                                if (debug) {
                                    System.out.println("[DEBUG]     validatedAttestedEntity: \"" + validatedAttestedEntity + "\"");
                                }
                            } else if (debug) {
                                System.out.println("[DEBUG]     validatedAttestedEntity: expected string, got " + parser.getCurrentToken());
                            }
                            break;
                            
                        default:
                            // Skip unknown keys
                            if (debug) {
                                System.out.println("[DEBUG]     Unknown key: " + key + ", skipping");
                            }
                            parser.skipChildren();
                            break;
                    }
                } else {
                    // Skip unexpected tokens
                    parser.skipChildren();
                }
            }
        }
        
        return provisioningInfo;
    }
}
