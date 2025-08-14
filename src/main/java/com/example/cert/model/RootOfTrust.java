package com.example.cert.model;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Represents the RootOfTrust structure in Android Attestation
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public class RootOfTrust {
    @JsonProperty("verifiedBootKey")
    private byte[] verifiedBootKey;
    
    @JsonProperty("deviceLocked")
    private Boolean deviceLocked;
    
    @JsonProperty("verifiedBootState")
    private VerifiedBootState verifiedBootState;
    
    @JsonProperty("verifiedBootHash")
    private byte[] verifiedBootHash;

    public RootOfTrust() {}

    public RootOfTrust(byte[] verifiedBootKey, Boolean deviceLocked, 
                      VerifiedBootState verifiedBootState, byte[] verifiedBootHash) {
        this.verifiedBootKey = verifiedBootKey;
        this.deviceLocked = deviceLocked;
        this.verifiedBootState = verifiedBootState;
        this.verifiedBootHash = verifiedBootHash;
    }

    // Getters and setters
    public byte[] getVerifiedBootKey() {
        return verifiedBootKey;
    }

    public void setVerifiedBootKey(byte[] verifiedBootKey) {
        this.verifiedBootKey = verifiedBootKey;
    }

    public Boolean getDeviceLocked() {
        return deviceLocked;
    }

    public void setDeviceLocked(Boolean deviceLocked) {
        this.deviceLocked = deviceLocked;
    }

    public VerifiedBootState getVerifiedBootState() {
        return verifiedBootState;
    }

    public void setVerifiedBootState(VerifiedBootState verifiedBootState) {
        this.verifiedBootState = verifiedBootState;
    }

    public byte[] getVerifiedBootHash() {
        return verifiedBootHash;
    }

    public void setVerifiedBootHash(byte[] verifiedBootHash) {
        this.verifiedBootHash = verifiedBootHash;
    }

    @Override
    public String toString() {
        return "RootOfTrust{" +
                "verifiedBootKey=" + (verifiedBootKey != null ? bytesToHex(verifiedBootKey) : "null") +
                ", deviceLocked=" + deviceLocked +
                ", verifiedBootState=" + verifiedBootState +
                ", verifiedBootHash=" + (verifiedBootHash != null ? bytesToHex(verifiedBootHash) : "null") +
                '}';
    }

    private static String bytesToHex(byte[] bytes) {
        if (bytes == null) return "null";
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
