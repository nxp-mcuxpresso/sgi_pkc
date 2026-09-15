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
 * @file  mcuxClSpake2p_Types.h
 * @brief Type, constant and status definitions of the @ref mcuxClSpake2p component
 *
 * @defgroup mcuxClSpake2p_Types mcuxClSpake2p_Types
 * @brief Defines all types and constants of @ref mcuxClSpake2p
 * @ingroup mcuxClSpake2p
 * @{
 */

#ifndef MCUXCLSPAKE2P_TYPES_H_
#define MCUXCLSPAKE2P_TYPES_H_

#include <stdint.h>

#include <mcuxClConfig.h> // Exported features flags header
#include <mcuxClCore_Platform.h>
#include <mcuxCsslFlowProtection.h>
#include <mcuxCsslAnalysis.h>
#include <mcuxClEcc_Constants.h>
#include <mcuxClHashModes_Constants.h>
#include <mcuxClToolchain.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief SPAKE2+ status code type
 *
 * This type provides information about the status of a SPAKE2+ operation that
 * has been performed.
 */
typedef uint32_t mcuxClSpake2p_Status_t;

#define MCUXCLSPAKE2P_STATUS_OK                 ((mcuxClSpake2p_Status_t) 0x0DDD2E03u)  ///< Operation was successful.
#define MCUXCLSPAKE2P_STATUS_INVALID_PARAMS     ((mcuxClSpake2p_Status_t) 0x0DDD53F8u)  ///< Parameters are invalid.
#define MCUXCLSPAKE2P_STATUS_INVALID_STATE      ((mcuxClSpake2p_Status_t) 0x0DDD5330u)  ///< The operation was called out of the mandated sequence, see #mcuxClSpake2p_Phase_t.
#define MCUXCLSPAKE2P_STATUS_INVALID_POINT      ((mcuxClSpake2p_Status_t) 0x0DDD5334u)  ///< A received key share is not a valid point of the group. Maps to PSA_ERROR_INVALID_ARGUMENT.
#define MCUXCLSPAKE2P_STATUS_CONFIRM_FAILED     ((mcuxClSpake2p_Status_t) 0x0DDD5374u)  ///< Verification of a received key confirmation value failed. Maps to PSA_ERROR_INVALID_SIGNATURE.
#define MCUXCLSPAKE2P_STATUS_NOT_SUPPORTED      ((mcuxClSpake2p_Status_t) 0x0DDD5338u)  ///< The requested variant or option is not enabled in this build.
#define MCUXCLSPAKE2P_STATUS_FAULT              ((mcuxClSpake2p_Status_t) 0x0DDDF0F0u)  ///< Fault occured (Unexpected behaviour)
#define MCUXCLSPAKE2P_STATUS_GENERIC_ERROR      ((mcuxClSpake2p_Status_t) 0x0DDDABABu)  ///< Generic error


/**
 * @brief Byte length of a SPAKE2+ scalar (w0, w1, x, y).
 *
 * A SPAKE2+ scalar lies in the same range as an elliptic curve private key of
 * the group used as SPAKE2+ primitive group, i.e. it is reduced modulo the order
 * n of the base point. Scalars are encoded big-endian.
 */
#define MCUXCLSPAKE2P_P256_SIZE_SCALAR              (MCUXCLECC_WEIERECC_SECP256R1_SIZE_PRIVATEKEY)

/**
 * @brief Byte length of an encoded SPAKE2+ curve point (shareP, shareV, L, M, N).
 *
 * All curve points are exchanged in SEC1 / X9.63 uncompressed format, i.e. as
 * the byte stream 0x04 || x || y with x and y being 32-byte big-endian integers.
 * Both [MATTER] and [CCC] mandate this encoding.
 */
#define MCUXCLSPAKE2P_P256_SIZE_POINT               (MCUXCLECC_WEIERECC_SECP256R1_SIZE_ENCPOINT_SEC_UNCOMPRESSED)

/**
 * @brief Byte length of a SPAKE2+ prover key blob (w0 || w1).
 *
 * This layout is byte-compatible with the export format of a PSA
 * PSA_KEY_TYPE_SPAKE2P_KEY_PAIR key.
 */
#define MCUXCLSPAKE2P_P256_SIZE_PROVER_BLOB         (2u * MCUXCLSPAKE2P_P256_SIZE_SCALAR)

/**
 * @brief Byte length of a SPAKE2+ verifier key blob (w0 || L).
 *
 * This layout is byte-compatible with the export format of a PSA
 * PSA_KEY_TYPE_SPAKE2P_PUBLIC_KEY key, and with the PAKE passcode verifier as
 * provisioned in [MATTER] and with the (w0, L) verifier of [CCC].
 */
#define MCUXCLSPAKE2P_P256_SIZE_VERIFIER_BLOB       (MCUXCLSPAKE2P_P256_SIZE_SCALAR + MCUXCLSPAKE2P_P256_SIZE_POINT)

/**
 * @brief Byte length of a key share (shareP / shareV, called pA / pB in [MATTER] and X / Y in [CCC]).
 */
#define MCUXCLSPAKE2P_P256_SIZE_KEY_SHARE           (MCUXCLSPAKE2P_P256_SIZE_POINT)

/**
 * @brief Byte length of a key confirmation value for HMAC-SHA-256 based variants.
 */
#define MCUXCLSPAKE2P_SIZE_CONFIRM_HMAC_SHA256      (MCUXCLHASH_OUTPUT_SIZE_SHA_256)

/**
 * @brief Byte length of a key confirmation value for CMAC-AES-128 based variants.
 */
#define MCUXCLSPAKE2P_SIZE_CONFIRM_CMAC_AES128      (16u)

/**
 * @brief Maximum byte length of a key confirmation value over all supported variants.
 */
#define MCUXCLSPAKE2P_MAX_SIZE_CONFIRM              (MCUXCLSPAKE2P_SIZE_CONFIRM_HMAC_SHA256)

/**
 * @brief Byte length of the shared secret of the [MATTER] variant (Ke).
 */
#define MCUXCLSPAKE2P_SIZE_SHARED_KEY_MATTER        (16u)

/**
 * @brief Byte length of the shared secret of the [CCC] variant (CK || SK).
 */
#define MCUXCLSPAKE2P_SIZE_SHARED_KEY_CCC           (32u)

/**
 * @brief Byte length of the shared secret of the [RFC9383] variant (K_shared).
 */
#define MCUXCLSPAKE2P_SIZE_SHARED_KEY_RFC9383       (MCUXCLHASH_OUTPUT_SIZE_SHA_256)

/**
 * @brief Maximum byte length of the shared secret over all supported variants.
 */
#define MCUXCLSPAKE2P_MAX_SIZE_SHARED_KEY           (32u)


/**
 * @brief Minimum recommended CPU workarea size (bytes) for @p session.
 *
 * No two of this component's underlying primitive calls (ECC arithmetic
 * operations/point decode, WeierECC key generation, HMAC-SHA-256, HKDF -
 * the dominant one) ever run concurrently, so this covers the largest of
 * them with headroom, confirmed against their memory-consumption headers
 * (mcuxClEcc_/mcuxClHmac_/mcuxClKey_Derivation_MemoryConsumption.h) on
 * mcxa5xx; consult those directly for a platform-specific tighter bound.
 */
#define MCUXCLSPAKE2P_WA_CPU_SIZE                    (2560u)

/**
 * @brief Minimum recommended PKC workarea size (bytes) for @p session.
 *
 * Sized the same way as #MCUXCLSPAKE2P_WA_CPU_SIZE; HKDF/HMAC use no PKC
 * workarea, so this is dominated by the ECC scalar multiplication.
 */
#define MCUXCLSPAKE2P_WA_PKC_SIZE                    (1536u)


/** @brief Pointer to w0 inside a prover or verifier key blob. */
#define MCUXCLSPAKE2P_BLOB_W0(pBlob)            ((pBlob))

/** @brief Pointer to w1 inside a prover key blob. */
#define MCUXCLSPAKE2P_BLOB_W1(pBlob)            (&(pBlob)[MCUXCLSPAKE2P_P256_SIZE_SCALAR])

/** @brief Pointer to L inside a verifier key blob. */
#define MCUXCLSPAKE2P_BLOB_L(pBlob)             (&(pBlob)[MCUXCLSPAKE2P_P256_SIZE_SCALAR])

/** @brief Evaluates to true if @p blobLen is the length of a prover key blob (w0 || w1). */
#define MCUXCLSPAKE2P_BLOB_IS_PROVER(blobLen)   ((MCUXCLSPAKE2P_P256_SIZE_PROVER_BLOB) == (blobLen))

/** @brief Evaluates to true if @p blobLen is the length of a verifier key blob (w0 || L). */
#define MCUXCLSPAKE2P_BLOB_IS_VERIFIER(blobLen) ((MCUXCLSPAKE2P_P256_SIZE_VERIFIER_BLOB) == (blobLen))


/**
 * @brief Maximum byte length of the context accepted by #mcuxClSpake2p_setContext.
 *
 * Override this value from the build configuration if a larger context is required.
 */
#ifndef MCUXCLSPAKE2P_MAX_CONTEXT_SIZE
#define MCUXCLSPAKE2P_MAX_CONTEXT_SIZE              (128u)
#endif

/**
 * @brief Maximum byte length of a participant identity accepted by #mcuxClSpake2p_setIdentity.
 *
 * Identities are only used by the [RFC9383] variants
 * (#MCUXCLSPAKE2P_VARIANT_RFC9383_HMAC_SHA256, #MCUXCLSPAKE2P_VARIANT_RFC9383_CMAC_AES128).
 */
#ifndef MCUXCLSPAKE2P_MAX_IDENTITY_SIZE
#define MCUXCLSPAKE2P_MAX_IDENTITY_SIZE             (64u)
#endif


/**
 * @brief SPAKE2+ protocol variant.
 *
 * A variant fixes the group, the key schedule, the key confirmation MAC and the
 * scalar reduction rule of the registration phase. All variants supported by
 * this component operate on NIST P-256 with SHA-256. The registration phase
 * itself is not implemented by this component.
 */
typedef enum
{
    /**
     * @brief SPAKE2+ as specified by Matter Specification, Version 1.2, as MATTER_PAKE.
     *
     * Based on draft-02 of SPAKE2+. Uses the single cipher suite
     * P256-SHA256-HKDF-HMAC-SHA256, HMAC-SHA-256 key confirmation and the
     * transcript layout of [MATTER] section 3.10.3, which includes the
     * protocol context, two empty identity fields and the points M and N.
     * The registration phase reduces the stretched password modulo n.
     * Corresponds to the PSA algorithm PSA_ALG_SPAKE2P_MATTER.
     *
     * @note The context must be hashed by the caller before
     *       #mcuxClSpake2p_setContext; see its documentation.
     */
    MCUXCLSPAKE2P_VARIANT_MATTER = 0u,

    /**
     * @brief SPAKE2+ as specified by the Car Connectivity Consortium Digital Key specification.
     *
     * Based on draft-02 of SPAKE2+. Uses CMAC-AES-128 key confirmation and the
     * transcript layout of [CCC] section 18.1.2, which contains only the key
     * shares, the shared secret points and w0. The registration phase
     * reduces the stretched password modulo (n-1) and adds one, following
     * FIPS 186-4 B.5.1. There is no corresponding PSA algorithm identifier.
     */
    MCUXCLSPAKE2P_VARIANT_CCC = 1u,

    /**
     * @brief SPAKE2+ as specified by [RFC9383], cipher suite P256-SHA256-HKDF-HMAC.
     *
     * Uses HMAC-SHA-256 key confirmation and the key schedule of [RFC9383]
     * section 3.3 and 3.4, including the caller supplied protocol context and
     * the optional participant identities. The registration phase
     * reduces the stretched password modulo n.
     * Corresponds to the PSA algorithm PSA_ALG_SPAKE2P_HMAC(PSA_ALG_SHA_256).
     */
    MCUXCLSPAKE2P_VARIANT_RFC9383_HMAC_SHA256 = 2u,

    /**
     * @brief SPAKE2+ as specified by [RFC9383], cipher suite P256-SHA256-HKDF-CMAC-AES-128.
     *
     * Identical to #MCUXCLSPAKE2P_VARIANT_RFC9383_HMAC_SHA256 (same key
     * schedule, transcript, context and identity handling), except that key
     * confirmation uses CMAC-AES-128 instead of HMAC-SHA-256 ([RFC9383]
     * section 3.4: "For CMAC-AES, each confirmation key MUST be of length k",
     * i.e. 16 bytes here, rather than the 32-byte HMAC key). This is a
     * standard [RFC9383] section 4 ciphersuite, distinct from #MCUXCLSPAKE2P_VARIANT_CCC:
     * it shares CCC's MAC algorithm but not its key schedule or transcript.
     * Corresponds to the PSA algorithm PSA_ALG_SPAKE2P_CMAC(PSA_ALG_SHA_256).
     */
    MCUXCLSPAKE2P_VARIANT_RFC9383_CMAC_AES128 = 3u
} mcuxClSpake2p_Variant_t;


/**
 * @brief SPAKE2+ protocol role.
 *
 * SPAKE2+ is an augmented PAKE, i.e. the two participants are not symmetric.
 * The mapping of the roles onto the roles of the embedding specification is:
 *
 * 
 * | This component               | [RFC9383] | [MATTER]                 | [CCC]   | PSA                 
 * | #MCUXCLSPAKE2P_ROLE_PROVER   | Prover    | Commissioner / Initiator | Device  | PSA_PAKE_ROLE_CLIENT
 * | #MCUXCLSPAKE2P_ROLE_VERIFIER | Verifier  | Commissionee / Responder | Vehicle | PSA_PAKE_ROLE_SERVER
 * 
 */
typedef enum
{
    /**
     * @brief The participant that proves knowledge of the password.
     *
     * Requires a prover key blob (w0 || w1).
     */
    MCUXCLSPAKE2P_ROLE_PROVER = 0u,

    /**
     * @brief The participant that verifies the proof of knowledge of the password.
     *
     * Requires a verifier key blob (w0 || L); see #mcuxClSpake2p_classifyKeyBlob
     * for why w1 itself is never accepted here.
     */
    MCUXCLSPAKE2P_ROLE_VERIFIER = 1u
} mcuxClSpake2p_Role_t;


/**
 * @brief Identity selector for #mcuxClSpake2p_setIdentity.
 */
typedef enum
{
    /** @brief The identity of the local participant, idProver or idVerifier depending on the role. */
    MCUXCLSPAKE2P_IDENTITY_OWN = 0u,

    /** @brief The identity of the remote participant. */
    MCUXCLSPAKE2P_IDENTITY_PEER = 1u
} mcuxClSpake2p_Identity_t;


/**
 * @brief Kind of a SPAKE2+ key blob, as determined by #mcuxClSpake2p_classifyKeyBlob.
 */
typedef enum
{
    /** @brief Prover key blob, holding w0 || w1. */
    MCUXCLSPAKE2P_BLOB_KIND_PROVER_W0W1 = 0u,

    /** @brief Verifier key blob, holding w0 || L. */
    MCUXCLSPAKE2P_BLOB_KIND_VERIFIER_W0L = 1u
} mcuxClSpake2p_BlobKind_t;


/**
 * @brief Phase of a SPAKE2+ operation.
 *
 * The phase records how far the operation has progressed and is used to reject
 * calls that are made out of the sequence mandated by the protocol. Both role
 * specific sequences are:
 *
 * @code
 * Prover:   init -> generateShare -> processShare  -> verifyConfirm  -> generateConfirm -> getSharedKey
 * Verifier: init -> processShare  -> generateShare -> generateConfirm -> verifyConfirm  -> getSharedKey
 * @endcode
 *
 * #mcuxClSpake2p_setContext and #mcuxClSpake2p_setIdentity may only be called
 * while the operation is in #MCUXCLSPAKE2P_PHASE_SETUP.
 */
typedef enum
{
    /** @brief The operation context is not initialized, or has been aborted. */
    MCUXCLSPAKE2P_PHASE_UNINITIALIZED = 0u,

    /** @brief The operation has been set up. Optional inputs may still be provided. */
    MCUXCLSPAKE2P_PHASE_SETUP = 1u,

    /** @brief Own share was generated */
    MCUXCLSPAKE2P_PHASE_SHARE_GENERATED = 2u,

    /** @brief Peer share was processed */
    MCUXCLSPAKE2P_PHASE_SHARE_PROCESSED = 3u,

    /** @brief Both key shares are known. The transcript can be computed. */
    MCUXCLSPAKE2P_PHASE_SHARES_EXCHANGED = 4u,

    /** @brief The local key confirmation value has been output. */
    MCUXCLSPAKE2P_PHASE_CONFIRM_GENERATED = 5u,

    /** @brief The peer key confirmation value has been verified successfully. */
    MCUXCLSPAKE2P_PHASE_CONFIRM_VERIFIED = 6u,

    /** @brief Key confirmation completed in both directions. The shared secret may be extracted. */
    MCUXCLSPAKE2P_PHASE_COMPLETE = 7u
} mcuxClSpake2p_Phase_t;


/**
 * @brief SPAKE2+ operation context.
 *
 * @attention This structure is exposed to allow static allocation by the caller.
 *            Its fields are internal to the @ref mcuxClSpake2p component and
 *            shall not be accessed directly.
 *
 * The context holds no PKC state and no reference to a @ref mcuxClSession across
 * calls; every hardware operation is completed within the call that starts it.
 * Two contexts may therefore be alive at the same time.
 *
 * The context contains secret key material and shall be cleared with
 * #mcuxClSpake2p_abort when it is no longer needed.
 */
typedef struct
{
    /** @brief Selected protocol variant. */
    mcuxClSpake2p_Variant_t variant;

    /** @brief Selected protocol role. */
    mcuxClSpake2p_Role_t role;

    /** @brief Progress of the operation, see #mcuxClSpake2p_Phase_t. */
    mcuxClSpake2p_Phase_t phase;

    /**
     * @brief Whether #confirmKeyProver / #confirmKeyVerifier / #sharedKey /
     *        #sharedKeyLen already hold this operation's key schedule.
     *
     * Set once by mcuxClSpake2p_ensureKeySchedule after it runs the Z/V,
     * transcript and derivation steps; checked by the same function to skip
     * that work on its second call (from whichever of
     * mcuxClSpake2p_generateConfirm / mcuxClSpake2p_verifyConfirm runs
     * second - both need the identical schedule, computed from context
     * state that does not change between the two calls). Internal
     * bookkeeping only, not part of the public phase state machine.
     */
    bool keyScheduleReady;

    /** @brief The registration value w0, big-endian. */
    ALIGNED uint8_t w0[MCUXCLSPAKE2P_P256_SIZE_SCALAR];

    /** @brief The registration value w1, big-endian. Only valid for #MCUXCLSPAKE2P_ROLE_PROVER. */
    ALIGNED uint8_t w1[MCUXCLSPAKE2P_P256_SIZE_SCALAR];

    /** @brief The registration point L, SEC1 uncompressed. Only valid for #MCUXCLSPAKE2P_ROLE_VERIFIER. */
    ALIGNED uint8_t L[MCUXCLSPAKE2P_P256_SIZE_POINT];

    /** @brief The ephemeral secret scalar x or y, big-endian. */
    ALIGNED uint8_t ephemeralScalar[MCUXCLSPAKE2P_P256_SIZE_SCALAR];

    /** @brief The key share of the prover, shareP / pA / X, SEC1 uncompressed. */
    uint8_t shareP[MCUXCLSPAKE2P_P256_SIZE_POINT];

    /** @brief The key share of the verifier, shareV / pB / Y, SEC1 uncompressed. */
    uint8_t shareV[MCUXCLSPAKE2P_P256_SIZE_POINT];

    /** @brief The key confirmation key of the prover, KcA / K2. */
    uint8_t confirmKeyProver[MCUXCLSPAKE2P_MAX_SIZE_CONFIRM];

    /** @brief The key confirmation key of the verifier, KcB / K1. */
    uint8_t confirmKeyVerifier[MCUXCLSPAKE2P_MAX_SIZE_CONFIRM];

    /** @brief The shared secret, Ke / SK / K_shared. */
    uint8_t sharedKey[MCUXCLSPAKE2P_MAX_SIZE_SHARED_KEY];

    /** @brief Byte length of the shared secret held in #sharedKey. */
    uint32_t sharedKeyLen;

    /**
     * @brief Protocol context, as supplied by the caller via
     *        #mcuxClSpake2p_setContext. Stored raw for every variant; see
     *        that function's doc comment for the per-variant meaning.
     */
    ALIGNED uint8_t context[MCUXCLSPAKE2P_MAX_CONTEXT_SIZE];

    /** @brief Byte length of the data held in #context. */
    uint32_t contextLen;

    /**
     * @brief Whether mcuxClSpake2p_setContext has been called at least once.
     *
     * Distinguishes "context explicitly set to empty" (true, #contextLen 0)
     * from "context never set" (false, #contextLen also 0): PSA requires
     * len(Context)||Context to be omitted entirely from the transcript in
     * the latter case.
     */
    bool contextSet;

    /** @brief Identity of the local participant. Only used by [RFC9383]. */
    uint8_t ownIdentity[MCUXCLSPAKE2P_MAX_IDENTITY_SIZE];

    /** @brief Byte length of the data held in #ownIdentity. */
    uint32_t ownIdentityLen;

    /** @brief Identity of the remote participant. Only used by [RFC9383]. */
    uint8_t peerIdentity[MCUXCLSPAKE2P_MAX_IDENTITY_SIZE];

    /** @brief Byte length of the data held in #peerIdentity. */
    uint32_t peerIdentityLen;
} mcuxClSpake2p_Context_t;


/**********************************************************/
/* Flow protection function identifiers                   */
/**********************************************************/

/**
 * @brief Flow protection function identifiers for @ref mcuxClSpake2p.
 *
 * MCUX_CSSL_FP_FUNCTION_ID() resolves an identifier @c id to the token
 * MCUX_CSSL_FP_FUNCID_##id, which is otherwise defined for CL-internal
 * components in includes/mcuxClCore_FunctionIdentifiers.h. That header is
 * generated by the CL library build and must not be modified or extended by
 * this component. The macros below provide the same identifiers, scoped to 
 * this component, using values that do not collide with any MCUX_CSSL_FP_FUNCID_* 
 * symbol defined by the CL library at the time of writing.
 *
 * @note These values are picked arbitrarily and are NOT part of the value
 *       range that the CL build's post-processing step is aware of. If this
 *       component is ever migrated into the CL library proper, these
 *       identifiers should be regenerated together with the rest of
 *       mcuxClCore_FunctionIdentifiers.h. Until then they only need to be
 *       distinct from each other and are used solely for internal flow
 *       control validation of this component's own functions.
 */
#define MCUX_CSSL_FP_FUNCID_mcuxClSpake2p_classifyKeyBlob        (0xDD03u)
#define MCUX_CSSL_FP_FUNCID_mcuxClSpake2p_init                   (0xDD05u)
#define MCUX_CSSL_FP_FUNCID_mcuxClSpake2p_setContext             (0xDD06u)
#define MCUX_CSSL_FP_FUNCID_mcuxClSpake2p_setIdentity            (0xDD09u)
#define MCUX_CSSL_FP_FUNCID_mcuxClSpake2p_generateShare          (0xDD0Au)
#define MCUX_CSSL_FP_FUNCID_mcuxClSpake2p_processShare           (0xDD0Cu)
#define MCUX_CSSL_FP_FUNCID_mcuxClSpake2p_generateConfirm        (0xDD11u)
#define MCUX_CSSL_FP_FUNCID_mcuxClSpake2p_verifyConfirm          (0xDD12u)
#define MCUX_CSSL_FP_FUNCID_mcuxClSpake2p_getSharedKey           (0xDD14u)
#define MCUX_CSSL_FP_FUNCID_mcuxClSpake2p_abort                  (0xDD18u)

/* Internal helper function identifiers, matching the decomposition actually
 * implemented in mcuxClSpake2p_Protocol.c / mcuxClSpake2p_KeySchedule.c. */
#define MCUX_CSSL_FP_FUNCID_mcuxClSpake2p_generateEphemeralKeyPair            (0xDD21u)
#define MCUX_CSSL_FP_FUNCID_mcuxClSpake2p_computeSharedPoints                 (0xDD22u)
#define MCUX_CSSL_FP_FUNCID_mcuxClSpake2p_buildTranscript                     (0xDD24u)
#define MCUX_CSSL_FP_FUNCID_mcuxClSpake2p_deriveKeySchedule                   (0xDD28u)
#define MCUX_CSSL_FP_FUNCID_mcuxClSpake2p_computeConfirmMac                   (0xDD30u)
#define MCUX_CSSL_FP_FUNCID_mcuxClSpake2p_hkdfExpand                          (0xDD41u)
#define MCUX_CSSL_FP_FUNCID_mcuxClSpake2p_ensureKeySchedule                   (0xDD42u)
#define MCUX_CSSL_FP_FUNCID_mcuxClSpake2p_resolveVariant                      (0xDD44u)
#define MCUX_CSSL_FP_FUNCID_mcuxClSpake2p_appendTranscriptElement             (0xDD48u)
#define MCUX_CSSL_FP_FUNCID_mcuxClSpake2p_wipeSpentSecrets                    (0xDD50u)


/**********************************************************/
/* Flow-protection helpers                            */
/**********************************************************/

/**
 * @brief Calls a flow-protected CL function and bails out on any deviation.
 *
 * Used to call flow-protected functions from not flow-protected calling 
 * functions.
 *
 * @param fn        The CL function being called; also supplies the expected
 *                  flow-protection token via #MCUX_CSSL_FP_FUNCTION_CALLED.
 * @param okStatus  The status value @p fn returns on success.
 * @param failWith  The #mcuxClSpake2p_Status_t to return if either the token
 *                  or the status deviates.
 * @param call      The full call expression.
 */
#define MCUXCLSPAKE2P_FP_CALL_OR_RETURN(fn, okStatus, failWith, call)     \
    do {                                                                  \
        MCUX_CSSL_FP_FUNCTION_CALL_BEGIN(_fpResult, _fpToken, call);      \
        if ((MCUX_CSSL_FP_FUNCTION_CALLED(fn) != _fpToken)                \
            || ((okStatus) != _fpResult))                                 \
        {                                                                 \
            return (failWith);                                            \
        }                                                                 \
        MCUX_CSSL_FP_FUNCTION_CALL_END();                                 \
    } while (false)

/**
 * @brief Early-exit step: calls an own mcuxClSpake2p_* function returning
 *        #mcuxClSpake2p_Status_t directly. On any non-OK result, exits
 *        @p exitFn immediately with that status.
 *
 * @param exitFn  The enclosing function, for #MCUX_CSSL_FP_FUNCTION_EXIT.
 * @param fn      The mcuxClSpake2p_* function being called; also supplies
 *                the expected flow-protection token via
 *                #MCUX_CSSL_FP_FUNCTION_CALLED.
 * @param call    The full call expression.
 */
#define MCUXCLSPAKE2P_STEP_OR_EXIT(exitFn, fn, call)                                  \
    do {                                                                              \
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(fn));                        \
        MCUX_CSSL_FP_FUNCTION_CALL(_stepResult, call);                                \
        if (MCUXCLSPAKE2P_STATUS_OK != _stepResult)                                   \
        {                                                                             \
            MCUX_CSSL_FP_FUNCTION_EXIT(exitFn, _stepResult);                          \
        }                                                                             \
    } while (false)

/**
 * @brief Early-exit step: calls a CryptoLib function with a single expected
 *        success status. Any deviation exits @p exitFn immediately with
 *        #MCUXCLSPAKE2P_STATUS_FAULT.
 *
 * @param exitFn    The enclosing function, for #MCUX_CSSL_FP_FUNCTION_EXIT.
 * @param fn        The CryptoLib function being called; also supplies the
 *                  expected flow-protection token via
 *                  #MCUX_CSSL_FP_FUNCTION_CALLED.
 * @param okStatus  The status value @p fn returns on success.
 * @param call      The full call expression.
 */
#define MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(exitFn, fn, okStatus, call)                    \
    do {                                                                              \
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(fn));                        \
        MCUX_CSSL_FP_FUNCTION_CALL(_stepResult, call);                                \
        if ((okStatus) != _stepResult)                                                \
        {                                                                             \
            MCUX_CSSL_FP_FUNCTION_EXIT(exitFn, MCUXCLSPAKE2P_STATUS_GENERIC_ERROR);   \
        }                                                                             \
    } while (false)

/**
 * @brief Early-exit step: calls a CryptoLib function with more than one
 *        distinguishable non-OK outcome, mapped by a caller-supplied
 *        expression. Any mapped result other than OK exits @p exitFn
 *        immediately with that mapped status.
 *
 * @param exitFn   The enclosing function, for #MCUX_CSSL_FP_FUNCTION_EXIT.
 * @param fn       The CryptoLib function being called; also supplies the
 *                 expected flow-protection token via
 *                 #MCUX_CSSL_FP_FUNCTION_CALLED.
 * @param call     The full call expression.
 * @param mapExpr  Expression over `_stepResult` yielding the
 *                 #mcuxClSpake2p_Status_t to check/exit with.
 */
#define MCUXCLSPAKE2P_STEP_LIB_MAP_OR_EXIT(exitFn, fn, call, mapExpr)                 \
    do {                                                                              \
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(fn));                        \
        MCUX_CSSL_FP_FUNCTION_CALL(_stepResult, call);                                \
        mcuxClSpake2p_Status_t _mapped = (mapExpr);                                   \
        if (MCUXCLSPAKE2P_STATUS_OK != _mapped)                                       \
        {                                                                             \
            MCUX_CSSL_FP_FUNCTION_EXIT(exitFn, _mapped);                              \
        }                                                                             \
    } while (false)


/**
 * @brief Declares a #mcuxClKey_Handle_t backed by stack descriptor storage.
 *
 * Key descriptors are allocated as a word array and reinterpreted, which is
 * the pattern used by the CL examples for opaque descriptor types.
 */
#define MCUXCLSPAKE2P_DECLARE_KEY_HANDLE(handleName)                          \
    uint32_t handleName##DescBuf[MCUXCLKEY_DESCRIPTOR_SIZE_IN_WORDS];         \
    MCUX_CSSL_ANALYSIS_START_PATTERN_REINTERPRET_MEMORY_OF_OPAQUE_TYPES()     \
    mcuxClKey_Handle_t handleName = (mcuxClKey_Handle_t) handleName##DescBuf; \
    MCUX_CSSL_ANALYSIS_STOP_PATTERN_REINTERPRET_MEMORY_OF_OPAQUE_TYPES()

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* MCUXCLSPAKE2P_TYPES_H_ */

/** @} */
