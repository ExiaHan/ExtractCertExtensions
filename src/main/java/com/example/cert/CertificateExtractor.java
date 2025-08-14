package com.example.cert;

import com.example.cert.model.KeyDescription;
import com.example.cert.model.ProvisioningInfo;
import com.example.cert.model.CombinedExtensions;
import com.example.cert.util.CertificateUtils;
import com.example.cert.util.JsonUtils;
import org.apache.commons.cli.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.io.File;
import java.security.Security;
import java.security.cert.X509Certificate;

/**
 * Main class for extracting Android Attestation Extensions from X.509 certificates
 */
public class CertificateExtractor {
    
    static {
        // Add Bouncy Castle provider
        Security.addProvider(new BouncyCastleProvider());
    }

    public static void main(String[] args) {
        Options options = createOptions();
        CommandLineParser parser = new DefaultParser();

        try {
            CommandLine cmd = parser.parse(options, args);

            if (cmd.hasOption("help")) {
                printHelp(options);
                return;
            }

            if (!cmd.hasOption("cert")) {
                System.err.println("Error: Certificate file is required.\n");
                printHelp(options);
                System.exit(1);
            }

            String certPath = cmd.getOptionValue("cert");
            boolean verbose = cmd.hasOption("verbose");
            boolean debug = cmd.hasOption("debug");
            boolean jsonOutput = cmd.hasOption("json");

            File certFile = new File(certPath);
            if (!certFile.exists()) {
                System.err.println("Certificate file not found: " + certPath);
                System.exit(1);
            }

            // Read and parse certificate
            X509Certificate certificate = CertificateUtils.readCertificate(certFile);
            
            // Always print certificate information first (unless JSON output)
            if (!jsonOutput) {
                printCertificateInfo(certificate);
                System.out.println();
            }

            // Extract Android Attestation Extension
            KeyDescription keyDescription = CertificateUtils.extractAttestationExtension(certificate, debug);
            
            // Extract Provisioning Information Extension
            ProvisioningInfo provisioningInfo = CertificateUtils.extractProvisioningInfoExtension(certificate, debug);
            
            if (keyDescription != null || provisioningInfo != null) {
                if (jsonOutput) {
                    // Create a combined output object for JSON
                    CombinedExtensions combined = new CombinedExtensions(keyDescription, provisioningInfo);
                    System.out.println(JsonUtils.toJson(combined));
                } else {
                    if (keyDescription != null) {
                        printKeyDescription(keyDescription, verbose);
                    }
                    if (provisioningInfo != null) {
                        if (keyDescription != null) {
                            System.out.println();
                        }
                        printProvisioningInfo(provisioningInfo);
                    }
                }
            } else {
                if (!jsonOutput) {
                    System.out.println("No Android Attestation or Provisioning Information Extensions found in certificate");
                }
            }

        } catch (ParseException e) {
            System.err.println("Error parsing command line arguments: " + e.getMessage());
            printHelp(options);
            System.exit(1);
        } catch (Exception e) {
            System.err.println("Error processing certificate: " + e.getMessage());
            if (args.length > 0 && (args[0].equals("-v") || args[0].equals("--verbose"))) {
                e.printStackTrace();
            }
            System.exit(1);
        }
    }

    private static Options createOptions() {
        Options options = new Options();

        options.addOption(Option.builder("c")
                .longOpt("cert")
                .hasArg()
                .argName("file")
                .desc("Path to X.509 certificate file")
                .build());

        options.addOption(Option.builder("j")
                .longOpt("json")
                .desc("Output result in JSON format")
                .build());

        options.addOption(Option.builder("v")
                .longOpt("verbose")
                .desc("Enable verbose output")
                .build());

        options.addOption(Option.builder("d")
                .longOpt("debug")
                .desc("Enable debug mode (print raw field data during extension parsing)")
                .build());

        options.addOption(Option.builder("h")
                .longOpt("help")
                .desc("Show this help message")
                .build());

        return options;
    }

    private static void printHelp(Options options) {
        HelpFormatter formatter = new HelpFormatter();
        formatter.printHelp("java -jar cert-extension-extractor.jar", 
                          "Extract Android Attestation Extensions from X.509 certificates", 
                          options, 
                          "\nExample: java -jar cert-extension-extractor.jar -c certificate.pem -v");
    }

    private static void printKeyDescription(KeyDescription keyDesc, boolean verbose) {
        System.out.println("=== Android Attestation Extension ===");
        System.out.println("Attestation Version: " + (keyDesc.getAttestationVersion() != null ? keyDesc.getAttestationVersion() : "null"));
        System.out.println("Attestation Security Level: " + (keyDesc.getAttestationSecurityLevel() != null ? keyDesc.getAttestationSecurityLevel() : "null"));
        System.out.println("KeyMint Version: " + (keyDesc.getKeyMintVersion() != null ? keyDesc.getKeyMintVersion() : "null"));
        System.out.println("KeyMint Security Level: " + (keyDesc.getKeyMintSecurityLevel() != null ? keyDesc.getKeyMintSecurityLevel() : "null"));
        System.out.println("Attestation Challenge: " + (keyDesc.getAttestationChallenge() != null ? bytesToHex(keyDesc.getAttestationChallenge()) : "null"));
        System.out.println("Unique ID: " + (keyDesc.getUniqueId() != null ? bytesToHex(keyDesc.getUniqueId()) : "null"));

        System.out.println("\n--- Software Enforced Authorizations ---");
        if (keyDesc.getSoftwareEnforced() != null) {
            printAuthorizationList(keyDesc.getSoftwareEnforced());
        } else {
            System.out.println("Software Enforced: null");
        }

        System.out.println("\n--- Hardware Enforced Authorizations ---");
        if (keyDesc.getHardwareEnforced() != null) {
            printAuthorizationList(keyDesc.getHardwareEnforced());
        } else {
            System.out.println("Hardware Enforced: null");
        }
    }

    private static void printAuthorizationList(com.example.cert.attestation.AuthorizationList authList) {
        System.out.println("Purpose: " + (authList.getPurposes() != null ? 
            authList.getPurposes() + " (" + com.example.cert.attestation.AuthorizationList.purposesToString(authList.getPurposes()) + ")" : "null"));
        System.out.println("Algorithm: " + (authList.getAlgorithm() != null ? 
            authList.getAlgorithm() + " (" + com.example.cert.util.AttestationStringUtils.algorithmToString(authList.getAlgorithm()) + ")" : "null"));
        System.out.println("Key Size: " + (authList.getKeySize() != null ? authList.getKeySize() : "null"));
        System.out.println("Digest: " + (authList.getDigests() != null ? 
            authList.getDigests() + " (" + com.example.cert.attestation.AuthorizationList.digestsToString(authList.getDigests()) + ")" : "null"));
        System.out.println("Padding: " + (authList.getPaddingModes() != null ? 
            authList.getPaddingModes() + " (" + com.example.cert.attestation.AuthorizationList.paddingModesToString(authList.getPaddingModes()) + ")" : "null"));
        System.out.println("EC Curve: " + (authList.getEcCurve() != null ? 
            authList.getEcCurve() + " (" + com.example.cert.util.AttestationStringUtils.ecCurveToString(authList.getEcCurve()) + ")" : "null"));
        System.out.println("RSA Public Exponent: " + (authList.getRsaPublicExponent() != null ? authList.getRsaPublicExponent() : "null"));
        System.out.println("Origin: " + (authList.getOrigin() != null ? 
            authList.getOrigin() + " (" + com.example.cert.attestation.AuthorizationList.originToString(authList.getOrigin()) + ")" : "null"));
        System.out.println("Creation Date: " + (authList.getCreationDateTime() != null ? authList.getCreationDateTime() : "null"));
        System.out.println("No Auth Required: " + (authList.getNoAuthRequired() != null ? authList.getNoAuthRequired() : "null"));
        System.out.println("User Auth Type: " + (authList.getUserAuthType() != null ? authList.getUserAuthType() : "null"));
        System.out.println("Auth Timeout: " + (authList.getAuthTimeout() != null ? authList.getAuthTimeout() : "null"));
        System.out.println("Allow While On Body: " + (authList.getAllowWhileOnBody() != null ? authList.getAllowWhileOnBody() : "null"));
        System.out.println("Trusted User Presence Required: " + (authList.getTrustedUserPresenceReq() != null ? authList.getTrustedUserPresenceReq() : "null"));
        System.out.println("Trusted Confirmation Required: " + (authList.getTrustedConfirmationReq() != null ? authList.getTrustedConfirmationReq() : "null"));
        System.out.println("Unlocked Device Required: " + (authList.getUnlockedDeviceReq() != null ? authList.getUnlockedDeviceReq() : "null"));
        System.out.println("Root of Trust: " + (authList.getRootOfTrust() != null ? authList.getRootOfTrust() : "null"));
        System.out.println("OS Version: " + (authList.getOsVersion() != null ? authList.getOsVersion() : "null"));
        System.out.println("OS Patch Level: " + (authList.getOsPatchLevel() != null ? authList.getOsPatchLevel() : "null"));
        System.out.println("Vendor Patch Level: " + (authList.getVendorPatchLevel() != null ? authList.getVendorPatchLevel() : "null"));
        System.out.println("Boot Patch Level: " + (authList.getBootPatchLevel() != null ? authList.getBootPatchLevel() : "null"));
        System.out.println("Rollback Resistance: " + (authList.getRollbackResistance() != null ? authList.getRollbackResistance() : "null"));
        System.out.println("Early Boot Only: " + (authList.getEarlyBootOnly() != null ? authList.getEarlyBootOnly() : "null"));
        System.out.println("Device Unique Attestation: " + (authList.getDeviceUniqueAttestation() != null ? authList.getDeviceUniqueAttestation() : "null"));
        System.out.println("Identity Credential Key: " + (authList.getIdentityCredentialKey() != null ? authList.getIdentityCredentialKey() : "null"));
        
        // Attestation App ID - show parsed version if available, otherwise raw hex
        if (authList.getAttestationApplicationId() != null) {
            System.out.println("Attestation App ID (parsed):");
            System.out.println(authList.getAttestationApplicationId().toString());
        } else {
            System.out.println("Attestation App ID: null");
        }
        
        System.out.println("Attestation ID Brand: " + (authList.getBrand() != null ? authList.getBrand() : "null"));
        System.out.println("Attestation ID Device: " + (authList.getDevice() != null ? authList.getDevice() : "null"));
        System.out.println("Attestation ID Product: " + (authList.getProduct() != null ? authList.getProduct() : "null"));
        System.out.println("Attestation ID Serial: " + (authList.getSerialNumber() != null ? authList.getSerialNumber() : "null"));
        System.out.println("Attestation ID IMEI: " + (authList.getImei() != null ? authList.getImei() : "null"));
        System.out.println("Attestation ID MEID: " + (authList.getMeid() != null ? authList.getMeid() : "null"));
        System.out.println("Attestation ID Manufacturer: " + (authList.getManufacturer() != null ? authList.getManufacturer() : "null"));
        System.out.println("Attestation ID Model: " + (authList.getModel() != null ? authList.getModel() : "null"));
        System.out.println("Attestation ID Second IMEI: " + (authList.getSecondImei() != null ? authList.getSecondImei() : "null"));
        System.out.println("Module Hash: " + (authList.getModuleHash() != null ? bytesToHex(authList.getModuleHash()) : "null"));
    }

    private static void printProvisioningInfo(ProvisioningInfo provisioningInfo) {
        System.out.println("=== Provisioning Information Extension ===");
        System.out.println("Certificates Issued: " + (provisioningInfo.getCertificatesIssued() != null ? provisioningInfo.getCertificatesIssued() : "null"));
        System.out.println("Issuer Name: " + (provisioningInfo.getIssuerName() != null ? provisioningInfo.getIssuerName() : "null"));
        System.out.println("Validated Attested Entity: " + (provisioningInfo.getValidatedAttestedEntity() != null ? provisioningInfo.getValidatedAttestedEntity() : "null"));
    }

    private static String bytesToHex(byte[] bytes) {
        if (bytes == null) return "null";
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private static void printCertificateInfo(X509Certificate certificate) {
        System.out.println("=== X.509 Certificate Information ===");
        
        // Basic Certificate Information
        System.out.println("Version: " + certificate.getVersion());
        System.out.println("Serial Number: " + certificate.getSerialNumber());
        System.out.println("Subject DN: " + certificate.getSubjectDN());
        System.out.println("Issuer DN: " + certificate.getIssuerDN());
        System.out.println("Not Before: " + certificate.getNotBefore());
        System.out.println("Not After: " + certificate.getNotAfter());
        System.out.println("Signature Algorithm: " + certificate.getSigAlgName());
        System.out.println("Public Key Algorithm: " + certificate.getPublicKey().getAlgorithm());
        System.out.println("Public Key Format: " + certificate.getPublicKey().getFormat());
        
        // Key Usage
        boolean[] keyUsage = certificate.getKeyUsage();
        if (keyUsage != null) {
            System.out.print("Key Usage: [");
            String[] keyUsageNames = {
                "Digital Signature", "Non Repudiation", "Key Encipherment", "Data Encipherment",
                "Key Agreement", "Key Cert Sign", "CRL Sign", "Encipher Only", "Decipher Only"
            };
            boolean first = true;
            for (int i = 0; i < keyUsage.length && i < keyUsageNames.length; i++) {
                if (keyUsage[i]) {
                    if (!first) System.out.print(", ");
                    System.out.print(keyUsageNames[i]);
                    first = false;
                }
            }
            System.out.println("]");
        } else {
            System.out.println("Key Usage: null");
        }
        
        // Extended Key Usage
        try {
            java.util.List<String> extKeyUsage = certificate.getExtendedKeyUsage();
            if (extKeyUsage != null) {
                System.out.println("Extended Key Usage: " + extKeyUsage);
            } else {
                System.out.println("Extended Key Usage: null");
            }
        } catch (java.security.cert.CertificateParsingException e) {
            System.out.println("Extended Key Usage: null (parsing error)");
        }
        
        // Subject Alternative Names
        try {
            java.util.Collection<java.util.List<?>> sanCollection = certificate.getSubjectAlternativeNames();
            if (sanCollection != null) {
                System.out.println("Subject Alternative Names: " + sanCollection);
            } else {
                System.out.println("Subject Alternative Names: null");
            }
        } catch (java.security.cert.CertificateParsingException e) {
            System.out.println("Subject Alternative Names: null (parsing error)");
        }
        
        // Issuer Alternative Names
        try {
            java.util.Collection<java.util.List<?>> ianCollection = certificate.getIssuerAlternativeNames();
            if (ianCollection != null) {
                System.out.println("Issuer Alternative Names: " + ianCollection);
            } else {
                System.out.println("Issuer Alternative Names: null");
            }
        } catch (java.security.cert.CertificateParsingException e) {
            System.out.println("Issuer Alternative Names: null (parsing error)");
        }
        
        // Basic Constraints
        int basicConstraints = certificate.getBasicConstraints();
        if (basicConstraints == -1) {
            System.out.println("Basic Constraints: Not a CA certificate");
        } else {
            System.out.println("Basic Constraints: CA certificate, max path length: " + 
                (basicConstraints == Integer.MAX_VALUE ? "unlimited" : basicConstraints));
        }
        
        // Extensions
        java.util.Set<String> criticalExtensions = certificate.getCriticalExtensionOIDs();
        java.util.Set<String> nonCriticalExtensions = certificate.getNonCriticalExtensionOIDs();
        
        if (criticalExtensions != null && !criticalExtensions.isEmpty()) {
            System.out.println("Critical Extensions: " + criticalExtensions);
        } else {
            System.out.println("Critical Extensions: null");
        }
        
        if (nonCriticalExtensions != null && !nonCriticalExtensions.isEmpty()) {
            System.out.println("Non-Critical Extensions: " + nonCriticalExtensions);
        } else {
            System.out.println("Non-Critical Extensions: null");
        }
    }
}
