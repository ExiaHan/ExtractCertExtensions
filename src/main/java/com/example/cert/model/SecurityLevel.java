package com.example.cert.model;

/**
 * Represents the Security Level enumeration in Android Attestation
 */
public enum SecurityLevel {
    SOFTWARE(0),
    TRUSTED_ENVIRONMENT(1),
    STRONGBOX(2);

    private final int value;

    SecurityLevel(int value) {
        this.value = value;
    }

    public int getValue() {
        return value;
    }

    public static SecurityLevel fromValue(int value) {
        for (SecurityLevel level : values()) {
            if (level.value == value) {
                return level;
            }
        }
        throw new IllegalArgumentException("Unknown SecurityLevel value: " + value);
    }

    @Override
    public String toString() {
        return name() + "(" + value + ")";
    }
}
