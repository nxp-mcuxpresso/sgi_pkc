/*--------------------------------------------------------------------------*/
/* Copyright 2026 NXP                                                       */
/*                                                                          */
/* SPDX-License-Identifier: BSD-3-Clause                                    */
/*                                                                          */
/* Redistribution and use in source and binary forms, with or without       */
/* modification, are permitted provided that the following conditions are   */
/* met:                                                                     */
/*                                                                          */
/* 1. Redistributions of source code must retain the above copyright        */
/*    notice, this list of conditions and the following disclaimer.         */
/*                                                                          */
/* 2. Redistributions in binary form must reproduce the above copyright     */
/*    notice, this list of conditions and the following disclaimer in the   */
/*    documentation and/or other materials provided with the distribution.  */
/*                                                                          */
/* 3. Neither the name of the copyright holder nor the names of its         */
/*    contributors may be used to endorse or promote products derived from  */
/*    this software without specific prior written permission.              */
/*                                                                          */
/* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS  */
/* IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED    */
/* TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A          */
/* PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT       */
/* HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,   */
/* SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED */
/* TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR   */
/* PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF   */
/* LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING     */
/* NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS       */
/* SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.             */
/*--------------------------------------------------------------------------*/

/**
 * @file  mcuxClSpake2p_Internal.h
 * @brief Internal declarations of the mcuxClSpake2p component.
 *
 * @attention Nothing in this file is part of the public API of the component.
 *            It is only used to share definitions between the mcuxClSpake2p_*.c
 *            translation units.
 */

#ifndef MCUXCLSPAKE2P_INTERNAL_H_
#define MCUXCLSPAKE2P_INTERNAL_H_

#include <stdint.h>

#include <mcuxClSpake2p.h>

#ifdef __cplusplus
extern "C" {
#endif




/**********************************************************/
/* Group constants                                         */
/**********************************************************/

/**
 * @internal
 * @brief The SPAKE2+ point M, SEC1 uncompressed, used by the prover.
 *
 * See mcuxClSpake2p_Constants.c for provenance/spec citations.
 */
extern const uint8_t mcuxClSpake2p_P256_M[MCUXCLSPAKE2P_P256_SIZE_POINT];

/**
 * @internal
 * @brief The SPAKE2+ point N, SEC1 uncompressed, used by the verifier.
 *
 * See #mcuxClSpake2p_P256_M.
 */
extern const uint8_t mcuxClSpake2p_P256_N[MCUXCLSPAKE2P_P256_SIZE_POINT];


/**********************************************************/
/* Byte-layout constants (no magic numbers)                 */
/**********************************************************/

/**
 * @internal
 * @brief Byte length of a bare (non-SEC1) curve point x||y, as consumed/produced
 *        by mcuxClEcc_ArithmeticOperation() and mcuxClEcc_WeierECC_DecodePoint().
 *
 * Distinct from #MCUXCLSPAKE2P_P256_SIZE_POINT (65 bytes), which is the SEC1
 * uncompressed wire/transcript form 0x04||x||y used everywhere else in this
 * component (shares, M, N, L, Z, V in the transcript TT).
 */
#define MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS        (MCUXCLECC_WEIERECC_NIST_P256_SIZE_PUBLICKEY)

/** @internal @brief The SEC1 uncompressed point tag byte, 0x04. */
#define MCUXCLSPAKE2P_SEC1_UNCOMPRESSED_TAG         (0x04u)

/** @internal @brief Byte length of the SEC1 tag prefixing an uncompressed point. */
#define MCUXCLSPAKE2P_SEC1_TAG_SIZE                 (1u)

/**
 * @internal
 * @brief Byte length of one length field in the transcript TT.
 *
 * [RFC9383] section 3.3 / [MATTER] section 3.10.3 / [CCC] section 18.1.2:
 * every length-prefixed transcript element uses an 8-byte little-endian length.
 */
#define MCUXCLSPAKE2P_TRANSCRIPT_LEN_FIELD_SIZE      (8u)

/** @internal @brief Half of a SHA-256 digest, the confirmation-key size for the draft-02 lineage. */
#define MCUXCLSPAKE2P_SIZE_HALF_SHA256               (16u)

/**
 * @internal
 * @brief Maximum number of length-prefixed elements in any variant's transcript TT.
 *
 * [RFC9383]/[MATTER]: Context, idProver, idVerifier, M, N, shareP, shareV, Z, V, w0 (10).
 * [CCC]: shareP, shareV, Z, V, w0 (5). The larger of the two bounds the buffer.
 */
#define MCUXCLSPAKE2P_TRANSCRIPT_MAX_ELEMENTS        (10u)

/**
 * @internal
 * @brief Upper bound on the byte length of the transcript TT, over all variants.
 *
 * 10 length fields (8 bytes each) + the largest variable-length payload
 * (RFC9383/MATTER: Context + 2 identities + M + N + shareP + shareV + Z + V + w0).
 */
#define MCUXCLSPAKE2P_MAX_TRANSCRIPT_SIZE                                 \
    (MCUXCLSPAKE2P_TRANSCRIPT_MAX_ELEMENTS * MCUXCLSPAKE2P_TRANSCRIPT_LEN_FIELD_SIZE \
     + MCUXCLSPAKE2P_MAX_CONTEXT_SIZE + 2u * MCUXCLSPAKE2P_MAX_IDENTITY_SIZE \
     + 6u * MCUXCLSPAKE2P_P256_SIZE_POINT + MCUXCLSPAKE2P_P256_SIZE_SCALAR)


/**********************************************************/
/* Variant decomposition (schedule x MAC)                    */
/**********************************************************/

/**
 * @internal
 * @brief Which of the three distinct key-schedule shapes a variant uses.
 *
 * The four public variants (#mcuxClSpake2p_Variant_t) reduce to exactly three
 * schedules; [RFC9383]'s HMAC and CMAC ciphersuites share the same schedule
 * and only differ in the MAC (#mcuxClSpake2p_MacKind_t) and, consequently, in
 * the confirmation-key length ([RFC9383] section 3.4: "the RECOMMENDED
 * [HMAC] key length is equal to the output length of the digest... For
 * CMAC-AES, each confirmation key MUST be of length k [128 bits]").
 */
typedef enum
{
    /**
     * @brief [RFC9383] section 3.3-3.4: K_main = Hash(TT); confirmation keys
     *        and K_shared are both derived from K_main via HKDF.
     */
    MCUXCLSPAKE2P_SCHEDULE_RFC9383 = 0u,

    /**
     * @brief [MATTER] section 3.10.4 (draft-02 lineage): Ka||Ke = Hash(TT);
     *        confirmation keys are derived from Ka (not K_main) via HKDF;
     *        Ke is output directly as the shared secret, with no further KDF.
     */
    MCUXCLSPAKE2P_SCHEDULE_MATTER = 1u,

    /**
     * @brief [CCC] section 18.1/18.4: CK||SK = Hash(TT) (short transcript,
     *        no context/identities/M/N); confirmation keys K1/K2 are derived
     *        from CK via HKDF with an info string extended by the TLV
     *        context bytes; CK||SK is output directly as the shared secret.
     */
    MCUXCLSPAKE2P_SCHEDULE_CCC = 2u
} mcuxClSpake2p_Schedule_t;

/**
 * @internal
 * @brief Which MAC algorithm a variant uses for key confirmation.
 */
typedef enum
{
    /** @brief HMAC-SHA-256, key length per #mcuxClSpake2p_Schedule_t. */
    MCUXCLSPAKE2P_MAC_HMAC_SHA256 = 0u,

    /** @brief CMAC-AES-128, 16-byte key. */
    MCUXCLSPAKE2P_MAC_CMAC_AES128 = 1u
} mcuxClSpake2p_MacKind_t;

/**
 * @internal
 * @brief Byte length of a key confirmation value, for a given MAC.
 *
 * Internal-only: depends on #mcuxClSpake2p_MacKind_t, which is not part of
 * the public API.
 */
#define MCUXCLSPAKE2P_SIZE_CONFIRM(mac) ((MCUXCLSPAKE2P_MAC_HMAC_SHA256 == (mac)) ?  \
                                          MCUXCLSPAKE2P_SIZE_CONFIRM_HMAC_SHA256 :   \
                                          MCUXCLSPAKE2P_SIZE_CONFIRM_CMAC_AES128)

/**
 * @internal
 * @brief Resolves the public #mcuxClSpake2p_Variant_t into the internal
 *        (schedule, MAC) pair that drives every other per-variant decision.
 *
 * @param[in]  variant  The public protocol variant.
 * @param[out] pSchedule Resolved key-schedule shape.
 * @param[out] pMac      Resolved MAC algorithm.
 *
 * @retval #MCUXCLSPAKE2P_STATUS_OK             Resolved.
 * @retval #MCUXCLSPAKE2P_STATUS_NOT_SUPPORTED  @p variant is not a recognized value.
 */
MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_resolveVariant)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_resolveVariant(
    mcuxClSpake2p_Variant_t variant,
    mcuxClSpake2p_Schedule_t *pSchedule,
    mcuxClSpake2p_MacKind_t *pMac
);


/**********************************************************/
/* Internal limits                                         */
/**********************************************************/

/**
 * @internal
 * @brief Maximum number of attempts to produce a non-neutral local key share.
 *
 * [CCC] section 18.1 ("Execution") requires, for both roles:
 *
 * > X shall not be the point at infinity and shall be on the chosen curve. A
 * > new x shall be generated, and a new X shall be calculated until the
 * > requirements for X are fulfilled before continuing the protocol.
 *
 * #mcuxClSpake2p_generateShare therefore redraws the ephemeral scalar and
 * recomputes the share whenever an intermediate or final point operation
 * reports #MCUXCLECC_STATUS_NEUTRAL_POINT. The loop is bounded so that a
 * stuck RNG or a faulted point operation cannot spin forever; reaching the
 * bound is treated as a fault, since for a correct implementation on P-256
 * each attempt fails only with probability ~2^-256.
 *
 * The retry is applied for every variant, not only [CCC]: it is required
 * there, and is a harmless defence-in-depth measure for [MATTER] and
 * [RFC9383], whose share must likewise be a member of the large prime-order
 * subgroup ([RFC9383] section 6).
 */
#define MCUXCLSPAKE2P_MAX_SHARE_ATTEMPTS            (4u)


/**************************************************************/
/* Key-schedule building blocks                               */
/**************************************************************/

/**
 * @internal
 * @brief Computes the SPAKE2+ shared points Z and V (SEC1 uncompressed, 65
 *        bytes each) from both key shares. See the implementation for the
 *        exact per-role formulas ([RFC9383] section 3.3).
 *
 * Exposed (non-static) so it can be exercised directly by unit tests against
 * the published Z/V intermediates of [RFC9383] Appendix C, [CCC] Appendix D
 * and draft-02 Appendix B, independently of the transcript and key-derivation
 * steps that consume it.
 */
MCUX_CSSL_FP_FUNCTION_DECL(mcuxClSpake2p_computeSharedPoints)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_computeSharedPoints(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx,
    uint8_t *pPointZ,
    uint8_t *pPointV
);

/**
 * @internal
 * @brief Builds the variant-specific transcript TT (length-prefixed element
 *        concatenation, not yet hashed).
 *
 * Pure byte assembly, no cryptographic primitive calls - exposed so it can be
 * unit-tested against the exact published TT byte strings of [RFC9383]
 * Appendix C and draft-02 Appendix B without needing a session or RNG.
 *
 * @param[in]  pCtx      The operation context (role, shares, w0, context, identities).
 * @param[in]  schedule  Selects the element list, see #mcuxClSpake2p_Schedule_t.
 * @param[in]  pPointZ   Z, 65-byte SEC1 uncompressed.
 * @param[in]  pPointV   V, 65-byte SEC1 uncompressed.
 * @param[out] pTT       Destination buffer, at least #MCUXCLSPAKE2P_MAX_TRANSCRIPT_SIZE bytes.
 * @param[out] pTTLen    Set to the number of bytes written to @p pTT.
 */
MCUX_CSSL_FP_FUNCTION_DECL(mcuxClSpake2p_buildTranscript)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_buildTranscript(
    mcuxClSpake2p_Context_t *pCtx,
    mcuxClSpake2p_Schedule_t schedule,
    const uint8_t *pPointZ,
    const uint8_t *pPointV,
    uint8_t *pTT,
    uint32_t *pTTLen
);

/**
 * @internal
 * @brief Hashes TT, splits/derives the confirmation keys and the shared
 *        secret per @p schedule, and stores them into @p pCtx.
 *
 * Fills pCtx->confirmKeyProver / confirmKeyVerifier / sharedKey / sharedKeyLen.
 * See the implementation for the exact per-schedule derivation
 * ([RFC9383] section 3.4, draft-02 section 4, [CCC] section 18.1/18.4).
 */
MCUX_CSSL_FP_FUNCTION_DECL(mcuxClSpake2p_deriveKeySchedule)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_deriveKeySchedule(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx,
    mcuxClSpake2p_Schedule_t schedule,
    mcuxClSpake2p_MacKind_t mac,
    const uint8_t *pTT,
    uint32_t ttLen
);

/**
 * @internal
 * @brief Computes a key confirmation MAC (HMAC-SHA-256 or CMAC-AES-128, per
 *        @p mac) over @p pMsg with @p pKey.
 */
MCUX_CSSL_FP_FUNCTION_DECL(mcuxClSpake2p_computeConfirmMac)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_computeConfirmMac(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_MacKind_t mac,
    const uint8_t *pKey,
    uint32_t keyLen,
    const uint8_t *pMsg,
    uint32_t msgLen,
    uint8_t *pOut,
    uint32_t *pOutLen
);

/**
 * @internal
 * @brief Wipes the long-lived secrets that become dead weight once an
 *        operation has reached #MCUXCLSPAKE2P_PHASE_COMPLETE: w0, w1,
 *        ephemeralScalar and both confirmation keys.
 *
 * Called by mcuxClSpake2p_generateConfirm / mcuxClSpake2p_verifyConfirm only
 * on the success path. Terminal failures (#MCUXCLSPAKE2P_STATUS_CONFIRM_FAILED,
 * #MCUXCLSPAKE2P_STATUS_FAULT, #MCUXCLSPAKE2P_STATUS_NOT_SUPPORTED and errors
 * of the key schedule) clear the whole context instead, which leaves it in
 * #MCUXCLSPAKE2P_PHASE_UNINITIALIZED. #MCUXCLSPAKE2P_STATUS_INVALID_PARAMS
 * (e.g. a too small output buffer) and #MCUXCLSPAKE2P_STATUS_INVALID_STATE are
 * retryable caller usage errors that haven't spent anything yet.
 *
 * @attention pCtx->sharedKey is intentionally not wiped here - it is still
 *            needed by mcuxClSpake2p_getSharedKey after COMPLETE, and is
 *            wiped only by mcuxClSpake2p_abort.
 */
MCUX_CSSL_FP_FUNCTION_DECL(mcuxClSpake2p_wipeSpentSecrets)
MCUX_CSSL_FP_PROTECTED_TYPE(void) mcuxClSpake2p_wipeSpentSecrets(
    mcuxClSpake2p_Context_t *pCtx
);



#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* MCUXCLSPAKE2P_INTERNAL_H_ */
