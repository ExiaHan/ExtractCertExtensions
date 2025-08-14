package com.example.cert.model;

import com.example.cert.attestation.AuthorizationList;

/**
 * Represents the KeyDescription structure in Android Attestation
 */
public class KeyDescription {
    private Integer attestationVersion;
    private SecurityLevel attestationSecurityLevel;
    private Integer keyMintVersion;
    private SecurityLevel keyMintSecurityLevel;
    private byte[] attestationChallenge;
    private byte[] uniqueId;
    private AuthorizationList softwareEnforced;
    private AuthorizationList hardwareEnforced;

    public KeyDescription() {}

    public KeyDescription(Integer attestationVersion, SecurityLevel attestationSecurityLevel,
                         Integer keyMintVersion, SecurityLevel keyMintSecurityLevel,
                         byte[] attestationChallenge, byte[] uniqueId,
                         AuthorizationList softwareEnforced, AuthorizationList hardwareEnforced) {
        this.attestationVersion = attestationVersion;
        this.attestationSecurityLevel = attestationSecurityLevel;
        this.keyMintVersion = keyMintVersion;
        this.keyMintSecurityLevel = keyMintSecurityLevel;
        this.attestationChallenge = attestationChallenge;
        this.uniqueId = uniqueId;
        this.softwareEnforced = softwareEnforced;
        this.hardwareEnforced = hardwareEnforced;
    }

    // Getters and setters
    public Integer getAttestationVersion() {
        return attestationVersion;
    }

    public void setAttestationVersion(Integer attestationVersion) {
        this.attestationVersion = attestationVersion;
    }

    public SecurityLevel getAttestationSecurityLevel() {
        return attestationSecurityLevel;
    }

    public void setAttestationSecurityLevel(SecurityLevel attestationSecurityLevel) {
        this.attestationSecurityLevel = attestationSecurityLevel;
    }

    public Integer getKeyMintVersion() {
        return keyMintVersion;
    }

    public void setKeyMintVersion(Integer keyMintVersion) {
        this.keyMintVersion = keyMintVersion;
    }

    public SecurityLevel getKeyMintSecurityLevel() {
        return keyMintSecurityLevel;
    }

    public void setKeyMintSecurityLevel(SecurityLevel keyMintSecurityLevel) {
        this.keyMintSecurityLevel = keyMintSecurityLevel;
    }

    public byte[] getAttestationChallenge() {
        return attestationChallenge;
    }

    public void setAttestationChallenge(byte[] attestationChallenge) {
        this.attestationChallenge = attestationChallenge;
    }

    public byte[] getUniqueId() {
        return uniqueId;
    }

    public void setUniqueId(byte[] uniqueId) {
        this.uniqueId = uniqueId;
    }

    public AuthorizationList getSoftwareEnforced() {
        return softwareEnforced;
    }

    public void setSoftwareEnforced(AuthorizationList softwareEnforced) {
        this.softwareEnforced = softwareEnforced;
    }

    public AuthorizationList getHardwareEnforced() {
        return hardwareEnforced;
    }

    public void setHardwareEnforced(AuthorizationList hardwareEnforced) {
        this.hardwareEnforced = hardwareEnforced;
    }

    @Override
    public String toString() {
        return "KeyDescription{" +
                "attestationVersion=" + attestationVersion +
                ", attestationSecurityLevel=" + attestationSecurityLevel +
                ", keyMintVersion=" + keyMintVersion +
                ", keyMintSecurityLevel=" + keyMintSecurityLevel +
                ", attestationChallenge=" + (attestationChallenge != null ? "[" + attestationChallenge.length + " bytes]" : "null") +
                ", uniqueId=" + (uniqueId != null ? "[" + uniqueId.length + " bytes]" : "null") +
                ", softwareEnforced=" + softwareEnforced +
                ", hardwareEnforced=" + hardwareEnforced +
                '}';
    }
}
