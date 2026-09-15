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
 * @file  mcuxClSpake2p_Functions.h
 * @brief Top-level API of the mcuxClSpake2p component
 *
 * This component implements the SPAKE2+ augmented PAKE protocol as required by:
 *  - [RFC9383]  SPAKE2+, an Augmented Password-Authenticated Key Exchange (PAKE) Protocol.
 *  - [MATTER]   Matter Specification, Version 1.2, section 3.10 and 4.13 (PASE), as MATTER_PAKE.
 *  - [CCC]      Car Connectivity Consortium Digital Key Technical Specification, section 18.
 *
 */

#ifndef MCUXCLSPAKE2P_FUNCTIONS_H_
#define MCUXCLSPAKE2P_FUNCTIONS_H_

#include <mcuxClConfig.h>
#include <mcuxClCore_Platform.h>
#include <mcuxCsslFlowProtection.h>
#include <mcuxClSession_Types.h>
#include <mcuxClSpake2p_Types.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup mcuxClSpake2p_Functions mcuxClSpake2p_Functions
 * @brief Defines all functions of @ref mcuxClSpake2p
 * @ingroup mcuxClSpake2p
 * @{
 */


/**********************************************************/
/* Key blob classification                                */
/**********************************************************/

/**
 * @brief Classifies and validates a SPAKE2+ key blob for a given role.
 *
 * This component does not implement the SPAKE2+ registration phase (deriving
 * w0/w1/L from a password): it operates on registration output that has
 * already been produced by the caller, in a byte layout compatible with the
 * PSA Certified Crypto API's SPAKE2+ key export formats (PSA Certified Crypto
 * API 1.5, section 9.5.9):
 *  - #MCUXCLSPAKE2P_P256_SIZE_PROVER_BLOB (w0 || w1): the export format of a
 *    PSA_KEY_TYPE_SPAKE2P_KEY_PAIR key.
 *  - #MCUXCLSPAKE2P_P256_SIZE_VERIFIER_BLOB (w0 || L): the export format of a
 *    PSA_KEY_TYPE_SPAKE2P_PUBLIC_KEY key.
 *
 * Exposed so that a caller (or a PSA driver wrapper) can validate a key blob
 * before calling #mcuxClSpake2p_init. #mcuxClSpake2p_init performs the same
 * check internally.
 *
 * The rule enforced is: a #MCUXCLSPAKE2P_ROLE_PROVER blob must have length
 * #MCUXCLSPAKE2P_P256_SIZE_PROVER_BLOB (w0 || w1). A #MCUXCLSPAKE2P_ROLE_VERIFIER
 * blob must have length #MCUXCLSPAKE2P_P256_SIZE_VERIFIER_BLOB (w0 || L).
 *
 * @note Only the (w0 || L) form is accepted for #MCUXCLSPAKE2P_ROLE_VERIFIER,
 *       by design, not as a missing feature: per [RFC9383] section 3.2, w1 is
 *       Prover-only - at registration only w0 and L (= w1*P) are shared with
 *       the Verifier, and w1 itself is discarded/never given to it. This is
 *       what makes SPAKE2+ an "augmented" PAKE: a compromised Verifier
 *       record (w0, L) does not hand an attacker w1, who must still brute-
 *       force the password to recover it, since L is a one-way EC-point
 *       encoding of w1. PSA reflects the same split at the type level -
 *       PSA_KEY_TYPE_SPAKE2P_KEY_PAIR (w0 || w1) versus
 *       PSA_KEY_TYPE_SPAKE2P_PUBLIC_KEY (w0 || L) - with no PSA key type for
 *       a Verifier holding w1. Accepting a (w0 || w1) blob for
 *       #MCUXCLSPAKE2P_ROLE_VERIFIER and deriving L = w1*P internally would
 *       therefore not be spec-compliant input handling; it is intentionally
 *       not supported.
 *
 * @param[in]  role       The role the blob is intended for.
 * @param[in]  keyBlobLen Byte length of the candidate key blob.
 * @param[out] pKind      On #MCUXCLSPAKE2P_STATUS_OK, set to the classified blob kind.
 *
 * @retval #MCUXCLSPAKE2P_STATUS_OK              @p keyBlobLen is valid for @p role.
 * @retval #MCUXCLSPAKE2P_STATUS_INVALID_PARAMS  @p keyBlobLen matches neither layout for @p role,
 *                                               or @p pKind is NULL.
 */
MCUX_CSSL_FP_FUNCTION_DECL(mcuxClSpake2p_classifyKeyBlob)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_classifyKeyBlob(
    mcuxClSpake2p_Role_t role,
    uint32_t keyBlobLen,
    mcuxClSpake2p_BlobKind_t *pKind
);


/**********************************************************/
/* Protocol setup                                         */
/**********************************************************/

/**
 * @brief Initializes a SPAKE2+ operation.
 *
 * Must be the first call on a newly allocated #mcuxClSpake2p_Context_t. May be
 * followed, while the context is still in #MCUXCLSPAKE2P_PHASE_SETUP, by
 * #mcuxClSpake2p_setContext and #mcuxClSpake2p_setIdentity, in any order.
 *
 * @note @p session's CPU and PKC workareas must be sized to cover this
 *       component's underlying primitive calls; use #MCUXCLSPAKE2P_WA_CPU_SIZE
 *       and #MCUXCLSPAKE2P_WA_PKC_SIZE unless a tighter platform-specific
 *       bound is needed.
 *
 * @param[in]     session    Handle for the current CL session.
 * @param[in,out] pCtx       The operation context to initialize.
 * @param[in]     variant    The protocol variant to run, see #mcuxClSpake2p_Variant_t.
 * @param[in]     role       The local role, see #mcuxClSpake2p_Role_t.
 * @param[in]     pKeyBlob   The SPAKE2+ key blob for @p role, see #mcuxClSpake2p_classifyKeyBlob.
 * @param[in]     keyBlobLen Byte length of @p pKeyBlob.
 *
 * @retval #MCUXCLSPAKE2P_STATUS_OK              The operation was initialized.
 * @retval #MCUXCLSPAKE2P_STATUS_INVALID_PARAMS  The @p keyBlobLen is not valid for @p role, 
 *                                               or some other input parameter validation 
 *                                               failed.
 * @retval #MCUXCLSPAKE2P_STATUS_INVALID_POINT   @p pKeyBlob contains a point (L) that is not on the curve.
 * @retval #MCUXCLSPAKE2P_STATUS_NOT_SUPPORTED   @p variant is not enabled in this build.
 * @retval #MCUXCLSPAKE2P_STATUS_FAULT           A fault was occured.
 */
MCUX_CSSL_FP_FUNCTION_DECL(mcuxClSpake2p_init)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_init(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx,
    mcuxClSpake2p_Variant_t variant,
    mcuxClSpake2p_Role_t role,
    const uint8_t *pKeyBlob,
    uint32_t keyBlobLen
);

/**
 * @brief Sets the protocol context (transcript / confirmation binding data) of
 *        a SPAKE2+ operation.
 *
 * Only valid while the operation is in #MCUXCLSPAKE2P_PHASE_SETUP. @p pData is
 * stored as-is, bounded by #MCUXCLSPAKE2P_MAX_CONTEXT_SIZE, and is not
 * processed further by this function. As with psa_pake_set_context(): if
 * this function is never called, len(Context)||Context is omitted entirely
 * from the transcript TT; if it is called with @p len == 0, a zero-length
 * Context is included. Note that despite the name, this data is not
 * necessarily part of the transcript TT itself for every variant - see the
 * per-variant description.
 *
 * The interpretation of @p pData depends on @p variant, passed to
 * #mcuxClSpake2p_init:
 *  - [MATTER]: the 32-byte digest Hash(ContextPrefixValue ||
 *    PBKDFParamRequest || PBKDFParamResponse) ([MATTER] section 3.10.3). The
 *    caller computes this hash before calling this function; see the
 *    @attention below.
 *
 *  - [CCC]: 
 *    The concatenation of the two TLV-encoded
 *    fields exchanged in the SPAKE2+ REQUEST command, tag 5Bh
 *    (V-OD-FW-vehicleList) followed by tag 5Ch (V-D-TX protocol versions), tag
 *    and length bytes included ([CCC] section 5.1.2.2 / Table 5-4, and section
 *    18.4 Listing 18-6, "Info" field). [CCC]'s transcript TT itself (see
 *    mcuxClSpake2p_KeySchedule.c) does not include this data; it is only used
 *    as part of the HKDF "info" input when deriving the confirmation keys K1 /
 *    K2.
 *
 *  - [RFC9383]: 
 *    The raw application defined
 *    context, stored as-is and included verbatim in the transcript TT
 *    ([RFC9383] section 3.3).
 *
 * @attention For #MCUXCLSPAKE2P_VARIANT_MATTER the caller must hash the
 *            context before calling this function and pass the resulting
 *            32-byte digest as @p pData. ContextPrefixValue is the 26-byte
 *            string "CHIP PAKE V1 Commissioning" without a terminating NUL;
 *            if the PBKDFParamRequest/PBKDFParamResponse messages are not
 *            exchanged, use empty strings for them ([MATTER] section
 *            3.10.3). Passing unhashed data does not cause an error here,
 *            but the resulting transcript will then differ from other
 *            [MATTER] implementations, so key confirmation will fail
 *            against them.
 *
 * @param[in]     session    Handle for the current CL session.
 * @param[in,out] pCtx       The operation context.
 * @param[in]     pData      The context data, interpretation as described above.
 * @param[in]     len        Byte length of @p pData.
 *
 * @retval #MCUXCLSPAKE2P_STATUS_OK             The context was recorded.
 * @retval #MCUXCLSPAKE2P_STATUS_INVALID_PARAMS  @p len too large, or a required
 *                                               pointer parameter is NULL.
 * @retval #MCUXCLSPAKE2P_STATUS_INVALID_STATE   The operation is not in
 *                                               #MCUXCLSPAKE2P_PHASE_SETUP.
 */
MCUX_CSSL_FP_FUNCTION_DECL(mcuxClSpake2p_setContext)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_setContext(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx,
    const uint8_t *pData,
    uint32_t len
);

/**
 * @brief Sets a participant identity of a SPAKE2+ operation.
 *
 * Only meaningful for #MCUXCLSPAKE2P_VARIANT_RFC9383_HMAC_SHA256, where the
 * transcript TT includes the length-prefixed idProver and idVerifier fields
 * ([RFC9383] section 3.3). If not called for either identity, a zero-length
 * string is used, which is the [RFC9383] default and matches [MATTER], which
 * always uses empty identities ([MATTER] section 3.10.3, two null-lengths).
 *
 * Only valid while the operation is in #MCUXCLSPAKE2P_PHASE_SETUP.
 *
 * @param[in,out] pCtx  The operation context.
 * @param[in]     which Whether @p pId is the own or the peer identity.
 * @param[in]     pId   The identity value.
 * @param[in]     len   Byte length of @p pId. Must not exceed #MCUXCLSPAKE2P_MAX_IDENTITY_SIZE.
 *
 * @retval #MCUXCLSPAKE2P_STATUS_OK             The identity was recorded.
 * @retval #MCUXCLSPAKE2P_STATUS_INVALID_PARAMS  Wrong phase, unsupported variant, @p len too
 *                                               large, or a required pointer parameter is NULL.
 */
MCUX_CSSL_FP_FUNCTION_DECL(mcuxClSpake2p_setIdentity)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_setIdentity(
    mcuxClSpake2p_Context_t *pCtx,
    mcuxClSpake2p_Identity_t which,
    const uint8_t *pId,
    uint32_t len
);


/**********************************************************/
/* Key exchange                                            */
/**********************************************************/

/**
 * @brief Computes and outputs the local key share.
 *
 * Computes shareP = x*P + w0*M for #MCUXCLSPAKE2P_ROLE_PROVER, or
 * shareV = y*P + w0*N for #MCUXCLSPAKE2P_ROLE_VERIFIER (using the notation of
 * [RFC9383]; called pA / pB in [MATTER] and X / Y in [CCC]), drawing a fresh
 * ephemeral scalar internally.
 *
 * Must be called by #MCUXCLSPAKE2P_ROLE_PROVER as the first key exchange call,
 * directly after setup. #MCUXCLSPAKE2P_ROLE_VERIFIER may only call it after
 * #mcuxClSpake2p_processShare has accepted the prover's share. This is the
 * order mandated by [RFC9383] section 3.1/3.3, [MATTER]'s Pake1/Pake2 message
 * sequence and [CCC] section 5.1.2/5.1.3; see #mcuxClSpake2p_Phase_t for the
 * two per-role sequences.
 *
 * The key share is output in SEC1 uncompressed form, i.e. 0x04 || x || y with
 * 32-byte big-endian coordinates, as required by [MATTER] section 3.10.1,
 * [CCC] section 5.1.2 and [RFC9383] Appendix C.
 *
 * @attention The session's random data generator must have been initialized
 *            with #mcuxClRandom_init before calling this function, using a mode
 *            whose security strength is at least 128 bits for P-256. The
 *            ephemeral scalar is drawn via #mcuxClKey_generate_keypair, which
 *            requires an initialized DRBG and PRNG ([RFC9383] section 6
 *            likewise mandates a cryptographically secure PRNG). Calling this
 *            function without an initialized RNG faults inside the underlying
 *            key generation rather than returning an error status.
 *
 * @param[in]     session Handle for the current CL session.
 * @param[in,out] pCtx    The operation context.
 * @param[out]    pOut    Buffer of #MCUXCLSPAKE2P_P256_SIZE_KEY_SHARE bytes to receive the key share.
 * @param[in,out] pOutLen In: capacity of @p pOut in bytes. Out: set to
 *                        #MCUXCLSPAKE2P_P256_SIZE_KEY_SHARE on success. Left
 *                        unchanged on error.
 *
 * @retval #MCUXCLSPAKE2P_STATUS_OK             The key share was computed.
 * @retval #MCUXCLSPAKE2P_STATUS_INVALID_PARAMS  @p pOutLen on input is smaller than #MCUXCLSPAKE2P_P256_SIZE_KEY_SHARE,
 *                                               or a required pointer parameter is NULL.
 * @retval #MCUXCLSPAKE2P_STATUS_INVALID_STATE   Called out of the mandated sequence.
 * @retval #MCUXCLSPAKE2P_STATUS_FAULT           A fault occured, or no
 *                                               valid share could be produced within
 *                                               the bounded number of attempts (see
 *                                               the point-at-infinity requirement in
 *                                               [CCC] section 18.1).
 */
MCUX_CSSL_FP_FUNCTION_DECL(mcuxClSpake2p_generateShare)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_generateShare(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx,
    uint8_t *pOut,
    uint32_t *pOutLen
);

/**
 * @brief Validates and records the peer's key share.
 *
 * Decodes @p pIn as a SEC1 uncompressed point and verifies that it lies on the
 * curve and is not the neutral point, then records it as the peer's share.
 *
 * Must be called by #MCUXCLSPAKE2P_ROLE_VERIFIER as the first key exchange
 * call, directly after setup. #MCUXCLSPAKE2P_ROLE_PROVER may only call it
 * after #mcuxClSpake2p_generateShare; see #mcuxClSpake2p_Phase_t.
 *
 * @param[in]     session Handle for the current CL session.
 * @param[in,out] pCtx    The operation context.
 * @param[in]     pIn     The peer's key share, #MCUXCLSPAKE2P_P256_SIZE_KEY_SHARE bytes, SEC1 uncompressed.
 * @param[in]     inLen   Byte length of @p pIn. Must equal #MCUXCLSPAKE2P_P256_SIZE_KEY_SHARE.
 *
 * @retval #MCUXCLSPAKE2P_STATUS_OK             The key share was accepted.
 * @retval #MCUXCLSPAKE2P_STATUS_INVALID_PARAMS  @p inLen is wrong, or a required pointer
 *                                               parameter is NULL.
 * @retval #MCUXCLSPAKE2P_STATUS_INVALID_POINT   @p pIn does not decode to a valid point. Maps to PSA_ERROR_INVALID_ARGUMENT.
 * @retval #MCUXCLSPAKE2P_STATUS_INVALID_STATE   Called out of the mandated sequence.
 * @retval #MCUXCLSPAKE2P_STATUS_FAULT           A fault occured.
 */
MCUX_CSSL_FP_FUNCTION_DECL(mcuxClSpake2p_processShare)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_processShare(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx,
    const uint8_t *pIn,
    uint32_t inLen
);

/**
 * @brief Computes and outputs the local key confirmation value.
 *
 * Both shares must have been exchanged first (#mcuxClSpake2p_generateShare and
 * #mcuxClSpake2p_processShare, in the per-role order of
 * #mcuxClSpake2p_Phase_t). On the first call after that,
 * this function additionally computes the shared points Z and V, builds the
 * transcript TT according to @p variant (passed to #mcuxClSpake2p_init) and
 * derives the confirmation keys and the shared secret from it; the key
 * confirmation MAC (HMAC-SHA-256 for #MCUXCLSPAKE2P_VARIANT_MATTER and
 * #MCUXCLSPAKE2P_VARIANT_RFC9383_HMAC_SHA256, CMAC-AES-128 for
 * #MCUXCLSPAKE2P_VARIANT_CCC) is computed over the peer's share.
 *
 * @attention The confirmation key used differs between #MCUXCLSPAKE2P_ROLE_PROVER
 *            and #MCUXCLSPAKE2P_ROLE_VERIFIER, and the mapping of confirmation
 *            key halves to roles is *not* the same between [MATTER] and [CCC].
 *            This is handled internally by variant.
 *
 * @attention [RFC9383] section 3.1/3.3, [MATTER] section 4.13.1.2 and [CCC]
 *            section 18.1 all mandate a verifier-first confirmation exchange.
 *            This is enforced per role: #MCUXCLSPAKE2P_ROLE_VERIFIER may call
 *            this immediately once shares are exchanged, but
 *            #MCUXCLSPAKE2P_ROLE_PROVER may only call this after having
 *            called #mcuxClSpake2p_verifyConfirm successfully. See the two
 *            sequences documented at #mcuxClSpake2p_Phase_t.
 *
 * @param[in]     session Handle for the current CL session.
 * @param[in,out] pCtx    The operation context.
 * @param[out]    pOut    Buffer to receive the confirmation value. Sized for the
 *                        variant, see #MCUXCLSPAKE2P_SIZE_CONFIRM_HMAC_SHA256 /
 *                        #MCUXCLSPAKE2P_SIZE_CONFIRM_CMAC_AES128, or use
 *                        #MCUXCLSPAKE2P_MAX_SIZE_CONFIRM to size for any variant.
 * @param[in,out] pOutLen In: capacity of @p pOut in bytes. Out: set to the
 *                        confirmation value length on success. Left unchanged
 *                        on error.
 *
 * @retval #MCUXCLSPAKE2P_STATUS_OK              The confirmation value was computed.
 * @retval #MCUXCLSPAKE2P_STATUS_INVALID_PARAMS  @p pOutLen on input is smaller than the variant's
 *                                               confirmation length, or a required pointer
 *                                               parameter is NULL.
 * @retval #MCUXCLSPAKE2P_STATUS_INVALID_STATE   Called out of the mandated sequence.
 * @retval #MCUXCLSPAKE2P_STATUS_INVALID_POINT   The peer's share, recorded earlier by
 *                                              #mcuxClSpake2p_processShare, turned out to be
 *                                              degenerate once combined with @p pCtx's key material.
 *                                              Maps to PSA_ERROR_INVALID_ARGUMENT.
 * @retval #MCUXCLSPAKE2P_STATUS_FAULT           A fault ouccured.
 */
MCUX_CSSL_FP_FUNCTION_DECL(mcuxClSpake2p_generateConfirm)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_generateConfirm(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx,
    uint8_t *pOut,
    uint32_t *pOutLen
);

/**
 * @brief Validates the peer's key confirmation value.
 *
 * Recomputes the expected confirmation value over the local share, using the
 * confirmation key of the peer's role, and compares it to @p pIn in constant
 * time.
 *
 * @attention Enforces the same verifier-first ordering as
 *            #mcuxClSpake2p_generateConfirm: #MCUXCLSPAKE2P_ROLE_PROVER may
 *            call this immediately once shares are exchanged, but
 *            #MCUXCLSPAKE2P_ROLE_VERIFIER may only call this after having
 *            called #mcuxClSpake2p_generateConfirm. See the two sequences
 *            documented at #mcuxClSpake2p_Phase_t.
 *
 * @param[in]     session Handle for the current CL session.
 * @param[in,out] pCtx    The operation context.
 * @param[in]     pIn     The peer's confirmation value.
 * @param[in]     inLen   Byte length of @p pIn. Must match the variant's confirmation length.
 *
 * @retval #MCUXCLSPAKE2P_STATUS_OK             The confirmation value is valid.
 * @retval #MCUXCLSPAKE2P_STATUS_CONFIRM_FAILED  The confirmation value is invalid. Maps to PSA_ERROR_INVALID_SIGNATURE.
 * @retval #MCUXCLSPAKE2P_STATUS_INVALID_STATE   Called out of the mandated sequence.
 * @retval #MCUXCLSPAKE2P_STATUS_INVALID_PARAMS  A required pointer parameter is NULL.
 * @retval #MCUXCLSPAKE2P_STATUS_INVALID_POINT   The peer's share, recorded earlier by
 *                                              #mcuxClSpake2p_processShare, turned out to be
 *                                              degenerate once combined with @p pCtx's key material.
 *                                              Maps to PSA_ERROR_INVALID_ARGUMENT.
 * @retval #MCUXCLSPAKE2P_STATUS_FAULT          A fault occured.
 */
MCUX_CSSL_FP_FUNCTION_DECL(mcuxClSpake2p_verifyConfirm)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_verifyConfirm(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx,
    const uint8_t *pIn,
    uint32_t inLen
);

/**
 * @brief Extracts the SPAKE2+ shared secret.
 *
 * Only valid once #MCUXCLSPAKE2P_PHASE_COMPLETE has been reached, i.e. after
 * this side's confirmation value has been generated and the peer's
 * confirmation value has been verified successfully.
 *
 * The returned value is Ke for #MCUXCLSPAKE2P_VARIANT_MATTER,
 * CK || SK for #MCUXCLSPAKE2P_VARIANT_CCC, and K_shared for
 * #MCUXCLSPAKE2P_VARIANT_RFC9383_HMAC_SHA256. 
 * 
 * If used to derive further keys, feed it into a key derivation function 
 * rather than using it directly, unless the embedding specification says otherwise.
 *
 * @param[in]     session Handle for the current CL session.
 * @param[in,out] pCtx    The operation context.
 * @param[out]    pOut    Buffer to receive the shared secret. Size for the variant,
 *                        see #MCUXCLSPAKE2P_SIZE_SHARED_KEY_MATTER /
 *                        #MCUXCLSPAKE2P_SIZE_SHARED_KEY_CCC /
 *                        #MCUXCLSPAKE2P_SIZE_SHARED_KEY_RFC9383, or use
 *                        #MCUXCLSPAKE2P_MAX_SIZE_SHARED_KEY to size for any variant.
 * @param[in,out] pOutLen In: capacity of @p pOut in bytes. Out: set to the
 *                        shared secret length on success. Left unchanged on
 *                        error.
 *
 * @retval #MCUXCLSPAKE2P_STATUS_OK             The shared secret was extracted.
 * @retval #MCUXCLSPAKE2P_STATUS_INVALID_PARAMS  @p pOutLen on input is smaller than the variant's
 *                                               shared secret length, or a required pointer
 *                                               parameter is NULL.
 * @retval #MCUXCLSPAKE2P_STATUS_INVALID_STATE   Called out of the mandated sequence.
 */
MCUX_CSSL_FP_FUNCTION_DECL(mcuxClSpake2p_getSharedKey)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_getSharedKey(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx,
    uint8_t *pOut,
    uint32_t *pOutLen
);

/**
 * @brief Aborts a SPAKE2+ operation and clears its secret state.
 *
 * Safe to call at any phase, including #MCUXCLSPAKE2P_PHASE_UNINITIALIZED, and
 * safe to call with @p pCtx == NULL, which is a no-op.
 * Clears all key material held in @p pCtx and resets it to
 * #MCUXCLSPAKE2P_PHASE_UNINITIALIZED. Does not free @p pCtx itself, which
 * remains owned by the caller.
 *
 * @param[in]     session Handle for the current CL session.
 * @param[in,out] pCtx    The operation context to abort.
 */
MCUX_CSSL_FP_FUNCTION_DECL(mcuxClSpake2p_abort)
MCUX_CSSL_FP_PROTECTED_TYPE(void) mcuxClSpake2p_abort(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx
);


/** @} */

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* MCUXCLSPAKE2P_FUNCTIONS_H_ */
