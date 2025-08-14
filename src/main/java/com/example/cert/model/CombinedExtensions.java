package com.example.cert.model;

/**
 * Combined container for all supported certificate extensions
 */
public class CombinedExtensions {
    private KeyDescription androidAttestation;
    private ProvisioningInfo provisioningInfo;

    public CombinedExtensions() {}

    public CombinedExtensions(KeyDescription androidAttestation, ProvisioningInfo provisioningInfo) {
        this.androidAttestation = androidAttestation;
        this.provisioningInfo = provisioningInfo;
    }

    public KeyDescription getAndroidAttestation() {
        return androidAttestation;
    }

    public void setAndroidAttestation(KeyDescription androidAttestation) {
        this.androidAttestation = androidAttestation;
    }

    public ProvisioningInfo getProvisioningInfo() {
        return provisioningInfo;
    }

    public void setProvisioningInfo(ProvisioningInfo provisioningInfo) {
        this.provisioningInfo = provisioningInfo;
    }
}
