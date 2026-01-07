package com.sensitiveinfo.internal.crypto

import com.sensitiveinfo.internal.util.AccessControlLegacy
import com.sensitiveinfo.internal.util.SecurityLevelLegacy

/**
 * Encapsulates all security configuration for a single key.
 *
 * **Purpose:**
 * This is the SINGLE SOURCE OF TRUTH for how a key should be created and used.
 * It includes:
 * - What authentication is required
 * - Which authenticators are allowed
 * - Whether to use StrongBox
 * - Whether to invalidate on biometric enrollment change
 *
 * **Determinism:**
 * When decrypting an entry, AccessResolutionLegacy is reconstructed from persisted
 * metadata. Using the SAME resolution ensures decryption works identically
 * to encryption.
 *
 * **API Abstraction:**
 * The resolution describes WHAT we want (e.g., "biometric + StrongBox").
 * KeyAuthenticationStrategyLegacy describes HOW to achieve it for each API level.
 */
internal data class AccessResolutionLegacy(
    val accessControl: AccessControlLegacy,
    val securityLevel: SecurityLevelLegacy,
    val requiresAuthentication: Boolean,
    val allowedAuthenticators: Int,
    val useStrongBox: Boolean,
    val invalidateOnEnrollment: Boolean
) {
    /**
     * Generates unique signature for this resolution.
     *
     * Used as part of the key alias to ensure different access controls
     * use different keys.
     */
    val signature: String
        get() = buildString {
            append(accessControl.name)
            append('_')
            append(if (requiresAuthentication) '1' else '0')
            append('_')
            append(allowedAuthenticators)
            append('_')
            append(if (useStrongBox) '1' else '0')
            append('_')
            append(if (invalidateOnEnrollment) '1' else '0')
        }
}
