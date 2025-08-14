# Certificate Extension Extractor

![VibeCoding](./vibe_coding_with_github_copilot.jpeg)

The Certificate Extension Extractor provides comprehensive X.509 certificate parsing and analysis, with specialized support for Android device certificate extensions.

## Features

- **Complete X.509 Certificate Analysis**: Displays all standard certificate fields including version, serial number, subject/issuer information, validity dates, key usage, extensions, and more
- **Android Attestation Extension (OID 1.3.6.1.4.1.11129.2.1.17)**: Full ASN.1 parsing with detailed authorization lists
- **Provisioning Information Extension (OID 1.3.6.1.4.1.11129.2.1.30)**: CBOR format parsing for provisioning data

## Features

- Parse X.509 certificates in PEM and DER formats
- Extract Android Attestation Extensions (OID: 1.3.6.1.4.1.11129.2.1.17)
- Extract Provisioning Information Extensions (OID: 1.3.6.1.4.1.11129.2.1.30)
- Support for complete Android Attestation ASN.1 schema:
  - KeyDescription structure
  - SecurityLevel enumeration
  - AuthorizationList with all defined tags
  - RootOfTrust structure
  - VerifiedBootState enumeration
- Support for Provisioning Information CBOR schema:
  - Certificates issued count
  - Validated attested entity (STRONG_BOX/TEE)
- Output in human-readable format or JSON
- Command-line interface with verbose mode
- Comprehensive error handling

## Requirements

- Java 11 or higher
- Maven 3.6+ for building

## Building

```bash
mvn clean compile
```

## Usage

### Standalone JAR (Recommended)

The project builds a self-contained JAR with all dependencies:

```bash
# Build the project
mvn clean package

# Basic usage
java -jar target/cert-extension-extractor-1.0.0-with-dependencies.jar -c certificate.pem

# Verbose output
java -jar target/cert-extension-extractor-1.0.0-with-dependencies.jar -c certificate.pem -v

# JSON output
java -jar target/cert-extension-extractor-1.0.0-with-dependencies.jar -c certificate.pem -j

# Help
java -jar target/cert-extension-extractor-1.0.0-with-dependencies.jar -h
```

## Example Output

### Human-readable format:
```
=== Android Attestation Extension ===
Attestation Version: 400
Attestation Security Level: TRUSTED_ENVIRONMENT(1)
KeyMint Version: 400
KeyMint Security Level: TRUSTED_ENVIRONMENT(1)
Attestation Challenge: ffffffffffffffffffffffffffffffffffffffffff

--- Hardware Enforced Authorizations ---
Purpose: [2, 4]
Algorithm: 3
Key Size: 2048
Digest: [4, 6]
Origin: 0
Creation Date: Mon Jan 01 00:00:00 UTC 1970
OS Version: 110000
OS Patch Level: 202301
... 
```

### JSON format:
```json
{
  "attestationVersion": 400,
  "attestationSecurityLevel": "TRUSTED_ENVIRONMENT",
  "keyMintVersion": 400,
  "keyMintSecurityLevel": "TRUSTED_ENVIRONMENT",
  "attestationChallenge": "YXR0ZXN0YXRpb25fY2hhbGxlbmdl",
  "softwareEnforced": { ... },
  "hardwareEnforced": { ... }
}
```

## Credits

This project reuse part of src from below projects:

+ [vvb2060-KeyAttestation](https://github.com/vvb2060/KeyAttestation)

## License

Licensed under the Apache License, Version 2.0 (the "License").
