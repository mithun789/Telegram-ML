package org.telegram.messenger.safety;

/** One reason behind a verdict, such as "the address uses look-alike letters". */
public final class Finding {
    public final String code;
    public final int weight;
    public final String message;

    public Finding(String code, int weight, String message) {
        this.code = code;
        this.weight = weight;
        this.message = message;
    }

    @Override
    public String toString() {
        return code + "(" + weight + "): " + message;
    }
}
