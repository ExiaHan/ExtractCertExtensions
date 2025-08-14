package com.example.cert.model;

/**
 * Represents the Provisioning Information Extension structure
 * OID: 1.3.6.1.4.1.11129.2.1.30
 * 
 * CBOR schema:
 * {
 *   1 : int,       ; certificates issued
 *   3 : string,    ; issuer name (e.g., "Google")
 *   4 : string,    ; validated attested entity (device type: STRONG_BOX/TEE)
 * }
 */
public class ProvisioningInfo {
    private Integer certificatesIssued;
    private String issuerName;
    private String validatedAttestedEntity;

    public ProvisioningInfo() {}

    public ProvisioningInfo(Integer certificatesIssued, String issuerName, String validatedAttestedEntity) {
        this.certificatesIssued = certificatesIssued;
        this.issuerName = issuerName;
        this.validatedAttestedEntity = validatedAttestedEntity;
    }

    public Integer getCertificatesIssued() {
        return certificatesIssued;
    }

    public void setCertificatesIssued(Integer certificatesIssued) {
        this.certificatesIssued = certificatesIssued;
    }

    public String getIssuerName() {
        return issuerName;
    }

    public void setIssuerName(String issuerName) {
        this.issuerName = issuerName;
    }

    public String getValidatedAttestedEntity() {
        return validatedAttestedEntity;
    }

    public void setValidatedAttestedEntity(String validatedAttestedEntity) {
        this.validatedAttestedEntity = validatedAttestedEntity;
    }

    @Override
    public String toString() {
        return "ProvisioningInfo{" +
                "certificatesIssued=" + certificatesIssued +
                ", issuerName='" + issuerName + '\'' +
                ", validatedAttestedEntity='" + validatedAttestedEntity + '\'' +
                '}';
    }
}
