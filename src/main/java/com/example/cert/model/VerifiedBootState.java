package com.example.cert.model;

/**
 * Represents the Verified Boot State enumeration in Android Attestation
 */
public enum VerifiedBootState {
    VERIFIED(0),
    SELF_SIGNED(1),
    UNVERIFIED(2),
    FAILED(3);

    private final int value;

    VerifiedBootState(int value) {
        this.value = value;
    }

    public int getValue() {
        return value;
    }

    public static VerifiedBootState fromValue(int value) {
        for (VerifiedBootState state : values()) {
            if (state.value == value) {
                return state;
            }
        }
        throw new IllegalArgumentException("Unknown VerifiedBootState value: " + value);
    }

    @Override
    public String toString() {
        return name() + "(" + value + ")";
    }
}
