/**
 * VaultX - Zero-Knowledge Client-Side Encryption
 * Uses Web Crypto API (AES-256-GCM + PBKDF2-HMAC-SHA256 Key Wrapping)
 */

window.VaultXEncryption = {

    toBase64: function (buffer) {
        const bytes = new Uint8Array(buffer);
        let binary = "";
        const len = bytes.byteLength;
        const chunkSize = 8192;
        for (let i = 0; i < len; i += chunkSize) {
            const chunk = bytes.subarray(i, Math.min(i + chunkSize, len));
            binary += String.fromCharCode.apply(null, chunk);
        }
        return btoa(binary);
    },

    toBase64Url: function (buffer) {
        return this.toBase64(buffer)
            .replace(/\+/g, "-")
            .replace(/\//g, "_")
            .replace(/=+$/, "");
    },

    fromBase64: function (text) {
        if (!text) {
            throw new Error("Decryption key or IV is missing.");
        }
        let cleaned = decodeURIComponent(text).trim();
        cleaned = cleaned.replace(/-/g, "+").replace(/_/g, "/");
        while (cleaned.length % 4 !== 0) {
            cleaned += "=";
        }

        try {
            const binary = atob(cleaned);
            const bytes = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i++) {
                bytes[i] = binary.charCodeAt(i);
            }
            return bytes;
        } catch (e) {
            throw new Error("Invalid encryption key format in share link.");
        }
    },

    generateSalt: function (length = 16) {
        if (!window.crypto || !crypto.getRandomValues) {
            throw new Error("Web Crypto CSPRNG is not available.");
        }
        const salt = crypto.getRandomValues(new Uint8Array(length));
        return this.toBase64(salt);
    },

    /**
     * Derives two independent 256-bit secrets from password + unique salt via PBKDF2-SHA256:
     *  - kek (first 256 bits): stays strictly client-side to wrap/unwrap the AES-256-GCM file key.
     *  - authProof (second 256 bits): sent to server for salted verification; never reveals password or kek.
     */
    derivePasswordKeys: async function (password, saltBase64, iterations = 150000) {
        if (!window.crypto || !crypto.subtle) {
            throw new Error("Web Crypto API is not available. Please use localhost or HTTPS.");
        }
        if (!password) {
            throw new Error("Password is required.");
        }

        const saltBytes = this.fromBase64(saltBase64);
        const passwordBytes = new TextEncoder().encode(password);

        const baseKey = await crypto.subtle.importKey(
            "raw",
            passwordBytes,
            "PBKDF2",
            false,
            ["deriveBits"]
        );

        const derivedBits = await crypto.subtle.deriveBits(
            {
                name: "PBKDF2",
                salt: saltBytes,
                iterations: iterations,
                hash: "SHA-256"
            },
            baseKey,
            512
        );

        const allBytes = new Uint8Array(derivedBits);
        const kekBytes = allBytes.slice(0, 32);
        const authBytes = allBytes.slice(32, 64);

        const kek = await crypto.subtle.importKey(
            "raw",
            kekBytes,
            { name: "AES-GCM" },
            false,
            ["encrypt", "decrypt"]
        );

        return {
            kek: kek,
            authProof: this.toBase64(authBytes)
        };
    },

    wrapAesKeyWithPassword: async function (rawAesKeyBase64, password, saltBase64, iterations = 150000) {
        const { kek, authProof } = await this.derivePasswordKeys(password, saltBase64, iterations);
        const rawKeyBytes = this.fromBase64(rawAesKeyBase64);
        const wrapIv = crypto.getRandomValues(new Uint8Array(12));

        const wrappedBuffer = await crypto.subtle.encrypt(
            {
                name: "AES-GCM",
                iv: wrapIv,
                tagLength: 128
            },
            kek,
            rawKeyBytes
        );

        const wrappedFragment = "pw." + this.toBase64Url(wrapIv) + "." + this.toBase64Url(wrappedBuffer);
        return {
            wrappedFragment: wrappedFragment,
            authProof: authProof
        };
    },

    unwrapAesKeyWithDerivedKek: async function (wrappedFragment, kek) {
        if (!wrappedFragment || !wrappedFragment.startsWith("pw.")) {
            throw new Error("Link fragment is missing password-wrapped encryption key.");
        }
        const parts = wrappedFragment.split(".");
        if (parts.length !== 3) {
            throw new Error("Malformed wrapped encryption key in share link.");
        }

        const wrapIv = this.fromBase64(parts[1]);
        const wrappedBytes = this.fromBase64(parts[2]);

        const rawKeyBuffer = await crypto.subtle.decrypt(
            {
                name: "AES-GCM",
                iv: wrapIv,
                tagLength: 128
            },
            kek,
            wrappedBytes
        );

        return this.toBase64(rawKeyBuffer);
    },

    unwrapAesKeyWithPassword: async function (wrappedFragment, password, saltBase64, iterations = 150000) {
        const { kek, authProof } = await this.derivePasswordKeys(password, saltBase64, iterations);
        const rawKeyBase64 = await this.unwrapAesKeyWithDerivedKek(wrappedFragment, kek);
        return { rawKeyBase64, authProof };
    },

    encryptFile: async function (file) {
        if (!window.crypto || !crypto.subtle) {
            throw new Error("Web Crypto API is not available. Please use localhost or HTTPS.");
        }

        const key = await crypto.subtle.generateKey(
            {
                name: "AES-GCM",
                length: 256
            },
            true,
            ["encrypt", "decrypt"]
        );

        const iv = crypto.getRandomValues(new Uint8Array(12));
        const fileData = await file.arrayBuffer();

        const encryptedData = await crypto.subtle.encrypt(
            {
                name: "AES-GCM",
                iv: iv,
                tagLength: 128
            },
            key,
            fileData
        );

        const rawKey = await crypto.subtle.exportKey("raw", key);

        return {
            encryptedData: encryptedData,
            iv: this.toBase64(iv),
            key: this.toBase64(rawKey)
        };
    },

    decryptFile: async function (encryptedData, ivText, keyText) {
        if (!window.crypto || !crypto.subtle) {
            throw new Error("Web Crypto API is not available. Please use localhost or HTTPS.");
        }

        const iv = this.fromBase64(ivText);
        const rawKey = this.fromBase64(keyText);

        const key = await crypto.subtle.importKey(
            "raw",
            rawKey,
            {
                name: "AES-GCM"
            },
            false,
            ["decrypt"]
        );

        return await crypto.subtle.decrypt(
            {
                name: "AES-GCM",
                iv: iv,
                tagLength: 128
            },
            key,
            encryptedData
        );
    }
};

console.log("VaultX WebCrypto AES-256 + PBKDF2 Engine Initialized");
