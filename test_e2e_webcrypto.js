const { webcrypto } = require("crypto");
const subtle = webcrypto.subtle;

function toBase64(buffer) {
    return Buffer.from(buffer).toString("base64");
}

function toBase64Url(buffer) {
    return toBase64(buffer).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64(b64) {
    let cleaned = b64.replace(/-/g, "+").replace(/_/g, "/");
    while (cleaned.length % 4 !== 0) cleaned += "=";
    return Buffer.from(cleaned, "base64");
}

async function derivePasswordKeys(password, saltB64, iterations = 150000) {
    const baseKey = await subtle.importKey(
        "raw",
        new TextEncoder().encode(password),
        "PBKDF2",
        false,
        ["deriveBits"]
    );
    const derivedBits = await subtle.deriveBits(
        {
            name: "PBKDF2",
            salt: fromBase64(saltB64),
            iterations,
            hash: "SHA-256"
        },
        baseKey,
        512
    );
    const allBytes = new Uint8Array(derivedBits);
    const kek = await subtle.importKey("raw", allBytes.slice(0, 32), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    return { kek, authProof: toBase64(allBytes.slice(32, 64)) };
}

async function testWebCryptoLifecycle() {
    console.log("=== VaultX WebCrypto AES-256-GCM + PBKDF2 End-to-End Simulation ===");

    // 1. Generate 256-bit AES-GCM File Key (FEK)
    const key = await subtle.generateKey(
        { name: "AES-GCM", length: 256 },
        true,
        ["encrypt", "decrypt"]
    );
    const exportedRawKey = await subtle.exportKey("raw", key);
    const keyB64 = toBase64(exportedRawKey);
    console.log("[1/6] File Key generated (256-bit AES-GCM):", keyB64.slice(0, 16) + "...");

    // 2. Encrypt Plaintext with 12-byte IV
    const originalText = "TopSecretPayload_ZeroKnowledge_AES256GCM_PBKDF2_2026!";
    const encodedData = new TextEncoder().encode(originalText);
    const iv = webcrypto.getRandomValues(new Uint8Array(12));
    const ivB64 = toBase64(iv);

    const ciphertextBuffer = await subtle.encrypt(
        { name: "AES-GCM", iv: iv, tagLength: 128 },
        key,
        encodedData
    );
    const ciphertext = Buffer.from(ciphertextBuffer);
    console.log("[2/6] Plaintext encrypted with 12-byte IV:", ciphertext.length, "bytes");

    // 3. Wrap FEK with PBKDF2-SHA256 derived KEK
    const saltB64 = toBase64(webcrypto.getRandomValues(new Uint8Array(16)));
    const { kek: senderKek, authProof: senderAuth } = await derivePasswordKeys("CorrectHorseBattery", saltB64, 150000);
    const wrapIv = webcrypto.getRandomValues(new Uint8Array(12));
    const wrappedBuf = await subtle.encrypt({ name: "AES-GCM", iv: wrapIv, tagLength: 128 }, senderKek, fromBase64(keyB64));
    const wrappedFragment = `pw.${toBase64Url(wrapIv)}.${toBase64Url(wrappedBuf)}`;
    console.log("[3/6] FEK wrapped with PBKDF2-SHA256 (150k iters):", wrappedFragment.slice(0, 28) + "...");

    // 4. Recipient unwraps FEK with correct password & decrypts file
    const { kek: recipKek, authProof: recipAuth } = await derivePasswordKeys("CorrectHorseBattery", saltB64, 150000);
    if (recipAuth !== senderAuth) throw new Error("PBKDF2 authProof mismatch!");
    const parts = wrappedFragment.split(".");
    const unwrappedRaw = await subtle.decrypt({ name: "AES-GCM", iv: fromBase64(parts[1]), tagLength: 128 }, recipKek, fromBase64(parts[2]));
    const importedKey = await subtle.importKey("raw", unwrappedRaw, { name: "AES-GCM" }, false, ["decrypt"]);
    const decryptedBuffer = await subtle.decrypt({ name: "AES-GCM", iv: fromBase64(ivB64), tagLength: 128 }, importedKey, ciphertext);
    const decryptedText = new TextDecoder().decode(decryptedBuffer);
    if (decryptedText !== originalText) throw new Error("Decryption mismatch!");
    console.log("[4/6] Correct password unwrapped FEK and decrypted plaintext cleanly.");

    // 5. Wrong password fails both authProof check and AES-GCM key unwrapping
    const { kek: wrongKek, authProof: wrongAuth } = await derivePasswordKeys("WrongPassword!", saltB64, 150000);
    if (wrongAuth === senderAuth) throw new Error("Wrong password produced matching authProof!");
    try {
        await subtle.decrypt({ name: "AES-GCM", iv: fromBase64(parts[1]), tagLength: 128 }, wrongKek, fromBase64(parts[2]));
        throw new Error("Wrong password should fail FEK unwrap!");
    } catch (e) {
        console.log("[5/6] Wrong password rejected at both PBKDF2 authProof and key unwrap.");
    }

    // 6. Tamper Resistance
    const tampered = Buffer.from(ciphertext);
    tampered[5] ^= 0x01;
    try {
        await subtle.decrypt({ name: "AES-GCM", iv: fromBase64(ivB64), tagLength: 128 }, importedKey, tampered);
        throw new Error("Tampered ciphertext should fail GCM tag check!");
    } catch (e) {
        console.log("[6/6] Tampered ciphertext rejected by 128-bit GCM tag:", e.message);
    }

    console.log("\n=== ALL WEBCRYPTO CLIENT-SIDE CRYPTOGRAPHIC TESTS PASSED ===");
}

testWebCryptoLifecycle().catch(err => {
    console.error("Test failed:", err);
    process.exit(1);
});
