package com.intrusion.app;

public class IntrusionRecord {
    private final double[] features;
    private final int label;

    public IntrusionRecord(double[] features, int label) {
        this.features = features;
        this.label = label;
    }

    public double[] getFeatures() {
        return features;
    }

    public int getLabel() {
        return label;
    }
}
