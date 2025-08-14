package com.example.cert.util;

import com.example.cert.model.KeyDescription;
import com.example.cert.model.ProvisioningInfo;
import com.example.cert.parser.AndroidAttestationParser;
import com.example.cert.parser.ProvisioningInfoParser;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.Extension;

import java.io.*;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Set;

/**
 * Utility class for certificate operations
 */
public class CertificateUtils {

    /**
     * Read X.509 certificate from file
     */
    public static X509Certificate readCertificate(File certFile) throws IOException, CertificateException {
        try (FileInputStream fis = new FileInputStream(certFile)) {
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            return (X509Certificate) factory.generateCertificate(fis);
        }
    }

    /**
     * Extract Android Attestation Extension from certificate
     */
    public static KeyDescription extractAttestationExtension(X509Certificate certificate) {
        return extractAttestationExtension(certificate, false);
    }

    /**
     * Extract Android Attestation Extension from certificate with debug option
     */
    public static KeyDescription extractAttestationExtension(X509Certificate certificate, boolean debug) {
        try {
            // Get certificate extensions
            Set<String> criticalExtensions = certificate.getCriticalExtensionOIDs();
            Set<String> nonCriticalExtensions = certificate.getNonCriticalExtensionOIDs();

            // Check for Android Attestation Extension
            String androidAttestationOid = AndroidAttestationParser.ANDROID_ATTESTATION_OID;
            
            byte[] extensionValue = null;
            if (criticalExtensions != null && criticalExtensions.contains(androidAttestationOid)) {
                extensionValue = certificate.getExtensionValue(androidAttestationOid);
                if (debug) {
                    System.out.println("[DEBUG] Found Android Attestation Extension in critical extensions");
                }
            } else if (nonCriticalExtensions != null && nonCriticalExtensions.contains(androidAttestationOid)) {
                extensionValue = certificate.getExtensionValue(androidAttestationOid);
                if (debug) {
                    System.out.println("[DEBUG] Found Android Attestation Extension in non-critical extensions");
                }
            }

            if (extensionValue != null) {
                if (debug) {
                    System.out.println("[DEBUG] Extension value length: " + extensionValue.length + " bytes");
                }
                
                // Create Extension object and parse
                Extension extension = new Extension(
                    new ASN1ObjectIdentifier(androidAttestationOid),
                    false, // critical flag doesn't matter for parsing
                    extensionValue
                );
                
                return AndroidAttestationParser.parseAttestationExtension(extension, debug);
            }

            if (debug) {
                System.out.println("[DEBUG] No Android Attestation Extension found");
            }
            return null;
        } catch (Exception e) {
            System.err.println("Error extracting attestation extension: " + e.getMessage());
            e.printStackTrace();
            return null;
        }
    }

    /**
     * Extract Provisioning Information Extension from certificate
     */
    public static ProvisioningInfo extractProvisioningInfoExtension(X509Certificate certificate) {
        return extractProvisioningInfoExtension(certificate, false);
    }

    /**
     * Extract Provisioning Information Extension from certificate with debug option
     */
    public static ProvisioningInfo extractProvisioningInfoExtension(X509Certificate certificate, boolean debug) {
        try {
            // Get certificate extensions
            Set<String> criticalExtensions = certificate.getCriticalExtensionOIDs();
            Set<String> nonCriticalExtensions = certificate.getNonCriticalExtensionOIDs();

            // Check for Provisioning Information Extension
            String provisioningInfoOid = ProvisioningInfoParser.PROVISIONING_INFO_OID;
            
            byte[] extensionValue = null;
            if (criticalExtensions != null && criticalExtensions.contains(provisioningInfoOid)) {
                extensionValue = certificate.getExtensionValue(provisioningInfoOid);
                if (debug) {
                    System.out.println("[DEBUG] Found Provisioning Info Extension in critical extensions");
                }
            } else if (nonCriticalExtensions != null && nonCriticalExtensions.contains(provisioningInfoOid)) {
                extensionValue = certificate.getExtensionValue(provisioningInfoOid);
                if (debug) {
                    System.out.println("[DEBUG] Found Provisioning Info Extension in non-critical extensions");
                }
            }

            if (extensionValue != null) {
                if (debug) {
                    System.out.println("[DEBUG] Extension value length: " + extensionValue.length + " bytes");
                }
                
                // Create Extension object and parse
                Extension extension = new Extension(
                    new ASN1ObjectIdentifier(provisioningInfoOid),
                    false, // critical flag doesn't matter for parsing
                    extensionValue
                );
                
                return ProvisioningInfoParser.parseProvisioningInfoExtension(extension, debug);
            }

            if (debug) {
                System.out.println("[DEBUG] No Provisioning Info Extension found");
            }
            return null;
        } catch (Exception e) {
            System.err.println("Error extracting provisioning info extension: " + e.getMessage());
            e.printStackTrace();
            return null;
        }
    }

    /**
     * Print certificate information
     */
    public static void printCertificateInfo(X509Certificate certificate) {
        System.out.println("=== Certificate Information ===");
        System.out.println("Subject: " + certificate.getSubjectDN());
        System.out.println("Issuer: " + certificate.getIssuerDN());
        System.out.println("Serial Number: " + certificate.getSerialNumber());
        System.out.println("Valid From: " + certificate.getNotBefore());
        System.out.println("Valid To: " + certificate.getNotAfter());
        System.out.println("Signature Algorithm: " + certificate.getSigAlgName());
        System.out.println("Version: " + certificate.getVersion());

        // Print extensions
        Set<String> criticalOids = certificate.getCriticalExtensionOIDs();
        Set<String> nonCriticalOids = certificate.getNonCriticalExtensionOIDs();

        if (criticalOids != null && !criticalOids.isEmpty()) {
            System.out.println("\nCritical Extensions:");
            for (String oid : criticalOids) {
                System.out.println("  " + oid);
            }
        }

        if (nonCriticalOids != null && !nonCriticalOids.isEmpty()) {
            System.out.println("\nNon-Critical Extensions:");
            for (String oid : nonCriticalOids) {
                System.out.println("  " + oid);
            }
        }
    }
}
