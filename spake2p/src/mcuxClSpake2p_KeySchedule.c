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
 * @file  mcuxClSpake2p_KeySchedule.c
 * @brief SPAKE2+ key schedule: transcript TT, shared points Z/V, confirmation
 *        key derivation, key confirmation MAC and shared secret extraction.
 *        Implements mcuxClSpake2p_generateConfirm, mcuxClSpake2p_verifyConfirm
 *        and mcuxClSpake2p_getSharedKey.
 *
 * Implements [RFC9383] section 3.3 ("Ke and Ka") and 3.4 ("Key confirmation"),
 * [MATTER] section 3.10.3 ("Computation of transcript TT") and 3.10.4
 * ("Computation of cA, cB and Ke", following the draft-02 SPAKE2+ key
 * schedule, NOT the [RFC9383] one - see the "IMPORTANT" comment below), and
 * [CCC] section 18.1 ("Execution", shared secret K) and 18.4 Listing 18-4
 * through 18-8 (CK/SK split, "Derivation of Evidence Keys" K1/K2, and
 * evidence M[1]/M[2]).
 */

#include <stdint.h>

#include <mcuxClCore_Platform.h>
#include <mcuxClSession_Types.h>
#include <mcuxClMemory.h>
#include <mcuxCsslAnalysis.h>
#include <mcuxCsslFlowProtection.h>
#include <mcuxCsslParamIntegrity.h>
#include <mcuxCsslMemory_Copy.h>
#include <mcuxCsslMemory_SecureCompare.h>
#include <mcuxCsslMemory_Constants.h>
#include <mcuxClBuffer.h>
#include <mcuxClHash.h>
#include <mcuxClHashModes.h>
#include <mcuxClHmac.h>
#include <mcuxClEcc.h>
#include <mcuxClKey.h>
#include <mcuxClKdfModes.h>
#include <mcuxClAes_KeyTypes.h>
#include <mcuxClMacModes.h>

#include <mcuxClSpake2p.h>
#include <internal/mcuxClSpake2p_Internal.h>

/* HKDF info strings: raw ASCII bytes, without the terminating NUL. */
static const uint8_t s_infoConfirmationKeys[] = {
    0x43u, 0x6fu, 0x6eu, 0x66u, 0x69u, 0x72u, 0x6du, 0x61u, 0x74u, 0x69u, 0x6fu, 0x6eu, 0x4bu, 0x65u, 0x79u, 0x73u
}; /* "ConfirmationKeys" */
#if defined(MCUXCL_FEATURE_SPAKE2P_VARIANT_RFC9383)
static const uint8_t s_infoSharedKey[] = {
    0x53u, 0x68u, 0x61u, 0x72u, 0x65u, 0x64u, 0x4bu, 0x65u, 0x79u
}; /* "SharedKey" */
#endif


/*
 * IMPORTANT: confirmation key half assignment
 * =============================================
 *
 * Every supported variant derives two confirmation keys from a common secret
 * (Ka for the draft-02 lineage / [MATTER], K_main for [RFC9383], CK for
 * [CCC]) and uses them so that each side's MAC is computed with the *other*
 * side's dedicated key, over the *peer's* share:
 *
 *   draft-02 / [MATTER] (draft-02 section 4, [MATTER] section 3.10.4):
 *     KcA || KcB = split(Ka)      (KcA = first/most significant half)
 *     cA := HMAC(KcA, pB)   -- computed and sent by the PROVER
 *     cB := HMAC(KcB, pA)   -- computed and sent by the VERIFIER
 *     => first half (KcA) is used by the PROVER.
 *
 *   [RFC9383] section 3.4:
 *     K_confirmP || K_confirmV = KDF(nil, K_main, "ConfirmationKeys")
 *     confirmP := MAC(K_confirmP, shareV)  -- sent by the PROVER
 *     confirmV := MAC(K_confirmV, shareP)  -- sent by the VERIFIER
 *     => first half (K_confirmP) is used by the PROVER, same rule as draft-02.
 *
 *   [CCC] (section 18.4, Listing 18-6/18-7/18-8):
 *     K1 || K2 = HKDF(CK, info)   (K1 = first/most significant half)
 *     M[1] := CMAC(K1, X)   -- computed and sent by the VEHICLE = VERIFIER
 *                              (X is the device/PROVER's share)
 *     M[2] := CMAC(K2, Y)   -- computed and sent by the DEVICE = PROVER
 *                              (Y is the vehicle/VERIFIER's share)
 *     => first half (K1) is used by the VERIFIER.
 *
 * The mapping of "first half" to role is therefore INVERTED between CCC and
 * the other two schedules. 
 */

/**
 * @internal
 * @brief Byte length of one confirmation-key half, for a given schedule/MAC.
 *
 * [RFC9383] section 3.4: with HMAC, the RECOMMENDED confirmation key length
 * equals the hash digest length (32 bytes for SHA-256); with CMAC-AES the key
 * MUST equal the AES key size (16 bytes). draft-02 section 4 / [MATTER]
 * section 3.10.4 always split a 16-byte Ka in half (|Ka| = |Ke| = 128 bits).
 * [CCC] section 18.4 Listing 18-6 always yields 16-byte K1/K2.
 */
static inline uint32_t mcuxClSpake2p_confirmKeySize(mcuxClSpake2p_Schedule_t schedule, mcuxClSpake2p_MacKind_t mac)
{
    if ((MCUXCLSPAKE2P_SCHEDULE_RFC9383 == schedule) && (MCUXCLSPAKE2P_MAC_HMAC_SHA256 == mac))
    {
        return MCUXCLHASH_OUTPUT_SIZE_SHA_256;
    }
    return MCUXCLSPAKE2P_SIZE_HALF_SHA256;
}

/**
 * @internal
 * @brief Byte length of the shared secret output, for a given schedule.
 *
 * [RFC9383] section 3.4: K_shared = KDF(..., 32 bytes).
 * draft-02 section 4 / [MATTER] section 3.10.4: Ke is half of the 32-byte
 * Ka||Ke split, i.e. 16 bytes.
 * [CCC] section 18.1: CK||SK, 16 bytes each, 32 bytes total.
 *
 * @return The shared secret size for a recognized @p schedule, or 0 for an
 *         unrecognized one. Every caller must treat 0 as a failure instead of
 *         silently defaulting to one of the known sizes.
 */
static inline uint32_t mcuxClSpake2p_sharedKeySize(mcuxClSpake2p_Schedule_t schedule)
{
    uint32_t ret;
    switch (schedule)
    {
        case MCUXCLSPAKE2P_SCHEDULE_RFC9383:
            ret = MCUXCLSPAKE2P_SIZE_SHARED_KEY_RFC9383;
            break;
        case MCUXCLSPAKE2P_SCHEDULE_MATTER:
            ret = MCUXCLSPAKE2P_SIZE_SHARED_KEY_MATTER;
            break;
        case MCUXCLSPAKE2P_SCHEDULE_CCC:
            ret = MCUXCLSPAKE2P_SIZE_SHARED_KEY_CCC;
            break;
        default:
            ret = 0u;
            break;
    }
    return ret;
}

/**********************************************************/
/* Shared points Z, V                                       */
/**********************************************************/

/**
 * @brief Computes the SPAKE2+ shared points Z and V from both key shares.
 *
 * [RFC9383] section 3.3 (identical formulas used by [MATTER] section 3.10 and
 * [CCC] section 18.1, only the variable names differ - pA/pB, X/Y, shareP/shareV):
 *
 *   PROVER   (has shareV = the verifier's share, called Y below):
 *     Z = ephemeralScalar * (Y - w0*N)
 *     V = w1 * (Y - w0*N)
 *   VERIFIER (has shareP = the prover's share, called X below):
 *     Z = ephemeralScalar * (X - w0*M)
 *     V = L * ephemeralScalar     [ == w1 * ephemeralScalar * P, since L = w1*P;
 *                                    this is why the verifier does not need w1 ]
 *
 * A neutral result from any of the four scalar multiplications or two point
 * subtractions maps to #MCUXCLSPAKE2P_STATUS_INVALID_POINT, mirroring how
 * mcuxClSpake2p_processShare treats a degenerate received share - [RFC9383]
 * section 6 requires the protocol to abort on such a combination even though
 * shareP/shareV were already individually validated on receipt.
 *
 * @param[out] pPointZ  Z, #MCUXCLSPAKE2P_P256_SIZE_POINT bytes, SEC1 uncompressed.
 * @param[out] pPointV  V, #MCUXCLSPAKE2P_P256_SIZE_POINT bytes, SEC1 uncompressed.
 */
MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_computeSharedPoints)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_computeSharedPoints(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx,
    uint8_t *pPointZ,
    uint8_t *pPointV
)
{
    MCUX_CSSL_FP_FUNCTION_ENTRY(mcuxClSpake2p_computeSharedPoints);

    const uint8_t *pSeedPoint;
    const uint8_t *pTheirShare;

    if (MCUXCLSPAKE2P_ROLE_PROVER == pCtx->role)
    {
        pSeedPoint  = mcuxClSpake2p_P256_N;
        pTheirShare = pCtx->shareV;
    }
    else if (MCUXCLSPAKE2P_ROLE_VERIFIER == pCtx->role)
    {
        pSeedPoint  = mcuxClSpake2p_P256_M;
        pTheirShare = pCtx->shareP;
    }
    else
    {
        /* Nothing secret has been written yet - safe to exit directly. */
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_computeSharedPoints, MCUXCLSPAKE2P_STATUS_FAULT);
    }

    /* seedPointMultiple (w0*N or w0*M, password-derived) and seedPointSub
     * are intermediate secrets; every early exit below wipes both explicitly
     * before returning. */
    ALIGNED uint8_t seedPointMultiple[MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS];
    ALIGNED uint8_t seedPointSub[MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS];

    MCUXCLBUFFER_INIT_RO(buffTheirShare,          session, &pTheirShare[MCUXCLSPAKE2P_SEC1_TAG_SIZE], MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS);
    MCUXCLBUFFER_INIT_RO(buffW0,                  session, pCtx->w0, sizeof(pCtx->w0));
    MCUXCLBUFFER_INIT_RO(buffW1,                  session, pCtx->w1, sizeof(pCtx->w1));
    MCUXCLBUFFER_INIT_RO(buffL,                   session, &pCtx->L[MCUXCLSPAKE2P_SEC1_TAG_SIZE], MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS);
    MCUXCLBUFFER_INIT_RO(buffEphemeralScalar,     session, pCtx->ephemeralScalar, sizeof(pCtx->ephemeralScalar));
    MCUXCLBUFFER_INIT_RO(buffSeedPoint,           session, &pSeedPoint[MCUXCLSPAKE2P_SEC1_TAG_SIZE], MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS);
    MCUXCLBUFFER_INIT(   buffZ,                   session, &pPointZ[MCUXCLSPAKE2P_SEC1_TAG_SIZE], MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS);
    MCUXCLBUFFER_INIT(   buffV,                   session, &pPointV[MCUXCLSPAKE2P_SEC1_TAG_SIZE], MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS);
    MCUXCLBUFFER_INIT(   buffSeedPointMultiple,   session, seedPointMultiple, sizeof(seedPointMultiple));
    MCUXCLBUFFER_INIT_RO(buffSeedPointMultipleRo, session, seedPointMultiple, sizeof(seedPointMultiple));
    MCUXCLBUFFER_INIT(   buffSeedPointSub,        session, seedPointSub, sizeof(seedPointSub));
    MCUXCLBUFFER_INIT_RO(buffSeedPointSubRo,      session, seedPointSub, sizeof(seedPointSub));

    /* w0 * N (prover) or w0 * M (verifier). */
    uint32_t seedPointMultipleSize = 0u;
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClEcc_ArithmeticOperation));
    MCUX_CSSL_FP_FUNCTION_CALL(retSeedMul,
        mcuxClEcc_ArithmeticOperation(session,
                                     mcuxClEcc_ArithmeticOperation_SecureScalarMult,
                                         MCUX_CSSL_ANALYSIS_START_SUPPRESS_DISCARD_CONST_QUALIFIER()
                                         (mcuxClEcc_Weier_DomainParams_t *) &mcuxClEcc_Weier_DomainParams_NIST_P256
                                         MCUX_CSSL_ANALYSIS_STOP_SUPPRESS_DISCARD_CONST_QUALIFIER(),
                                     buffW0, sizeof(pCtx->w0),
                                     buffSeedPoint, MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS,
                                     buffSeedPointMultiple, &seedPointMultipleSize));
    if ((MCUXCLECC_STATUS_OK != retSeedMul) || (sizeof(seedPointMultiple) != seedPointMultipleSize))
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(seedPointMultiple, sizeof(seedPointMultiple));
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(seedPointSub, sizeof(seedPointSub));
        mcuxClSpake2p_Status_t mapped = (MCUXCLECC_STATUS_NEUTRAL_POINT == retSeedMul) ?
            MCUXCLSPAKE2P_STATUS_INVALID_POINT : MCUXCLSPAKE2P_STATUS_FAULT;
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_computeSharedPoints, mapped);
    }

    /* Their share minus the seed-point multiple: (Y - w0*N) or (X - w0*M). */
    uint32_t seedPointSubSize = 0u;
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClEcc_ArithmeticOperation));
    MCUX_CSSL_FP_FUNCTION_CALL(retSub,
        mcuxClEcc_ArithmeticOperation(session,
                                     mcuxClEcc_ArithmeticOperation_PointSub,
                                     MCUX_CSSL_ANALYSIS_START_SUPPRESS_DISCARD_CONST_QUALIFIER()
                                     (mcuxClEcc_Weier_DomainParams_t *) &mcuxClEcc_Weier_DomainParams_NIST_P256
                                     MCUX_CSSL_ANALYSIS_STOP_SUPPRESS_DISCARD_CONST_QUALIFIER(),
                                     buffTheirShare, MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS,
                                     buffSeedPointMultipleRo, sizeof(seedPointMultiple),
                                     buffSeedPointSub, &seedPointSubSize));
    if ((MCUXCLECC_STATUS_OK != retSub) || (sizeof(seedPointSub) != seedPointSubSize))
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(seedPointMultiple, sizeof(seedPointMultiple));
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(seedPointSub, sizeof(seedPointSub));
        mcuxClSpake2p_Status_t mapped = (MCUXCLECC_STATUS_NEUTRAL_POINT == retSub) ?
            MCUXCLSPAKE2P_STATUS_INVALID_POINT : MCUXCLSPAKE2P_STATUS_FAULT;
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_computeSharedPoints, mapped);
    }

    /*
     * Prover:   Z = ephemeralScalar * (Y - w0*N), V = w1 * (Y - w0*N)
     * Verifier: Z = ephemeralScalar * (X - w0*M), V = ephemeralScalar * L
     */
    mcuxCl_InputBuffer_t buffVScalar;
    uint32_t sizeVScalar;
    if (MCUXCLSPAKE2P_ROLE_PROVER == pCtx->role)
    {
        buffVScalar = buffW1;
        sizeVScalar = sizeof(pCtx->w1);
    }
    else
    {
        buffVScalar = buffEphemeralScalar;
        sizeVScalar = sizeof(pCtx->ephemeralScalar);
    }
    mcuxCl_InputBuffer_t buffVPoint = (MCUXCLSPAKE2P_ROLE_PROVER == pCtx->role) ? buffSeedPointSubRo : buffL;

    /* Compute Z. */
    uint32_t sizeZ = 0;
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClEcc_ArithmeticOperation));
    MCUX_CSSL_FP_FUNCTION_CALL(retZ,
        mcuxClEcc_ArithmeticOperation(session,
                                     mcuxClEcc_ArithmeticOperation_SecureScalarMult,
                                     MCUX_CSSL_ANALYSIS_START_SUPPRESS_DISCARD_CONST_QUALIFIER()
                                     (mcuxClEcc_Weier_DomainParams_t *) &mcuxClEcc_Weier_DomainParams_NIST_P256
                                     MCUX_CSSL_ANALYSIS_STOP_SUPPRESS_DISCARD_CONST_QUALIFIER(),
                                     buffEphemeralScalar, sizeof(pCtx->ephemeralScalar),
                                     buffSeedPointSubRo, MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS,
                                     buffZ, &sizeZ));
    if ((MCUXCLECC_STATUS_OK != retZ) || (MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS != sizeZ))
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(seedPointMultiple, sizeof(seedPointMultiple));
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(seedPointSub, sizeof(seedPointSub));
        mcuxClSpake2p_Status_t mapped = (MCUXCLECC_STATUS_NEUTRAL_POINT == retZ) ?
            MCUXCLSPAKE2P_STATUS_INVALID_POINT : MCUXCLSPAKE2P_STATUS_FAULT;
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_computeSharedPoints, mapped);
    }

    /* Compute V. */
    uint32_t sizeV = 0;
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClEcc_ArithmeticOperation));
    MCUX_CSSL_FP_FUNCTION_CALL(retV,
        mcuxClEcc_ArithmeticOperation(session,
                                     mcuxClEcc_ArithmeticOperation_SecureScalarMult,
                                     MCUX_CSSL_ANALYSIS_START_SUPPRESS_DISCARD_CONST_QUALIFIER()
                                     (mcuxClEcc_Weier_DomainParams_t *) &mcuxClEcc_Weier_DomainParams_NIST_P256
                                     MCUX_CSSL_ANALYSIS_STOP_SUPPRESS_DISCARD_CONST_QUALIFIER(),
                                     buffVScalar, sizeVScalar,
                                     buffVPoint, MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS,
                                     buffV, &sizeV));
    if ((MCUXCLECC_STATUS_OK != retV) || (MCUXCLSPAKE2P_P256_SIZE_POINT_COORDS != sizeV))
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(seedPointMultiple, sizeof(seedPointMultiple));
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(seedPointSub, sizeof(seedPointSub));
        mcuxClSpake2p_Status_t mapped = (MCUXCLECC_STATUS_NEUTRAL_POINT == retV) ?
            MCUXCLSPAKE2P_STATUS_INVALID_POINT : MCUXCLSPAKE2P_STATUS_FAULT;
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_computeSharedPoints, mapped);
    }

    /* Complete the SEC1 uncompressed encoding of Z and V. */
    pPointZ[0] = MCUXCLSPAKE2P_SEC1_UNCOMPRESSED_TAG;
    pPointV[0] = MCUXCLSPAKE2P_SEC1_UNCOMPRESSED_TAG;

    /* seedPointMultiple and seedPointSub wiped unconditionally on the
     * success path too. */
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
    MCUXCLMEMORY_FP_MEMORY_CLEAR(seedPointMultiple, sizeof(seedPointMultiple));
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
    MCUXCLMEMORY_FP_MEMORY_CLEAR(seedPointSub, sizeof(seedPointSub));

    MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_computeSharedPoints, MCUXCLSPAKE2P_STATUS_OK);
}


/**********************************************************/
/* Transcript                                               */
/**********************************************************/

/**
 * @internal
 * @brief Appends one length-prefixed element to the transcript being built,
 *        bounds-checked against the end of the destination buffer.
 *
 * @param[in,out] pCursor  Current write position; advanced past the appended
 *                         8-byte length field and @p len data bytes.
 * @param[in]     pEnd     One-past-the-last valid byte of the destination buffer.
 * @param[in]     pSrc     Element data.
 * @param[in]     len      Element byte length.
 * @retval true   Appended successfully.
 * @retval false  Would have overflowed the destination buffer; *pCursor is unchanged.
 */
MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_appendTranscriptElement)
static MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_appendTranscriptElement(
    uint8_t **pCursor,
    const uint8_t *pEnd,
    const uint8_t *pSrc,
    uint32_t len
)
{
    MCUX_CSSL_FP_FUNCTION_ENTRY(mcuxClSpake2p_appendTranscriptElement);

    uint32_t remaining = (uint32_t)pEnd - (uint32_t)*pCursor;
    if ((remaining < MCUXCLSPAKE2P_TRANSCRIPT_LEN_FIELD_SIZE)
        || ((remaining - MCUXCLSPAKE2P_TRANSCRIPT_LEN_FIELD_SIZE) < len))
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_appendTranscriptElement, MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);
    }

    /* [RFC9383]/[MATTER]/[CCC] all specify transcript element lengths as
     * 8-byte little-endian integers. All lengths handled by this component
     * fit into 32 bits, so the upper 4 bytes are always zero. */
    (*pCursor)[0] = (uint8_t) (len & 0xFFu);
    (*pCursor)[1] = (uint8_t) ((len >> 8) & 0xFFu);
    (*pCursor)[2] = (uint8_t) ((len >> 16) & 0xFFu);
    (*pCursor)[3] = (uint8_t) ((len >> 24) & 0xFFu);
    (*pCursor)[4] = 0x00u;
    (*pCursor)[5] = 0x00u;
    (*pCursor)[6] = 0x00u;
    (*pCursor)[7] = 0x00u;
    *pCursor = *pCursor + 8;

    remaining = (uint32_t)pEnd - (uint32_t)*pCursor;
    MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_appendTranscriptElement, mcuxCsslMemory_Copy, MCUXCSSLMEMORY_STATUS_OK,
        mcuxCsslMemory_Copy(
            MCUX_CSSL_PI_PROTECT(pSrc, *pCursor, remaining, len),
            pSrc, *pCursor, remaining, len));

    *pCursor = *pCursor + len;

    MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_appendTranscriptElement, MCUXCLSPAKE2P_STATUS_OK);
}

MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_buildTranscript)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_buildTranscript(
    mcuxClSpake2p_Context_t *pCtx,
    mcuxClSpake2p_Schedule_t schedule,
    const uint8_t *pPointZ,
    const uint8_t *pPointV,
    uint8_t *pTT,
    uint32_t *pTTLen
)
{
    MCUX_CSSL_FP_FUNCTION_ENTRY(mcuxClSpake2p_buildTranscript);

    uint8_t *cursor = pTT;
    const uint8_t *pEnd = pTT + MCUXCLSPAKE2P_MAX_TRANSCRIPT_SIZE;

#if defined(MCUXCL_FEATURE_SPAKE2P_VARIANT_CCC)
    if (MCUXCLSPAKE2P_SCHEDULE_CCC == schedule)
    {
        /*
         * [CCC] section 18.1: K = SHA-256(len(X)||X||len(Y)||Y||len(Z)||Z||
         * len(V)||V||len(w0)||w0). X = shareP, Y = shareV regardless of role
         * (fixed identities device=X=prover, vehicle=Y=verifier - not
         * "local"/"peer"). No context, no identities, no M/N.
         */
        MCUXCLSPAKE2P_STEP_OR_EXIT(mcuxClSpake2p_buildTranscript, mcuxClSpake2p_appendTranscriptElement,
            mcuxClSpake2p_appendTranscriptElement(&cursor, pEnd, pCtx->shareP, sizeof(pCtx->shareP)));
        MCUXCLSPAKE2P_STEP_OR_EXIT(mcuxClSpake2p_buildTranscript, mcuxClSpake2p_appendTranscriptElement,
            mcuxClSpake2p_appendTranscriptElement(&cursor, pEnd, pCtx->shareV, sizeof(pCtx->shareV)));
        MCUXCLSPAKE2P_STEP_OR_EXIT(mcuxClSpake2p_buildTranscript, mcuxClSpake2p_appendTranscriptElement,
            mcuxClSpake2p_appendTranscriptElement(&cursor, pEnd, pPointZ, MCUXCLSPAKE2P_P256_SIZE_POINT));
        MCUXCLSPAKE2P_STEP_OR_EXIT(mcuxClSpake2p_buildTranscript, mcuxClSpake2p_appendTranscriptElement,
            mcuxClSpake2p_appendTranscriptElement(&cursor, pEnd, pPointV, MCUXCLSPAKE2P_P256_SIZE_POINT));
        MCUXCLSPAKE2P_STEP_OR_EXIT(mcuxClSpake2p_buildTranscript, mcuxClSpake2p_appendTranscriptElement,
            mcuxClSpake2p_appendTranscriptElement(&cursor, pEnd, pCtx->w0, sizeof(pCtx->w0)));
    }
    else
#endif
#if defined(MCUXCL_FEATURE_SPAKE2P_VARIANT_MATTER) || defined(MCUXCL_FEATURE_SPAKE2P_VARIANT_RFC9383)
    if ((MCUXCLSPAKE2P_SCHEDULE_RFC9383 == schedule) || (MCUXCLSPAKE2P_SCHEDULE_MATTER == schedule))
    {
        /*
         * draft-02 / [MATTER] section 3.10.3 and [RFC9383] section 3.3:
         * TT = len(Context)||Context||len(idProver)||idProver||
         *      len(idVerifier)||idVerifier||len(M)||M||len(N)||N||
         *      len(shareP)||shareP||len(shareV)||shareV||len(Z)||Z||
         *      len(V)||V||len(w0)||w0.
         * len(Context)||Context is omitted entirely if
         * mcuxClSpake2p_setContext was never called (matches
         * psa_pake_set_context()'s documented behavior).
         * [MATTER] always uses empty identities (pCtx->ownIdentityLen/
         * peerIdentityLen are 0 unless mcuxClSpake2p_setIdentity was called,
         * which mcuxClSpake2p_setIdentity itself restricts to RFC9383).
         */
        const uint8_t *idProver = NULL;
        const uint8_t *idVerifier = NULL;
        uint32_t idProverLen = 0u;
        uint32_t idVerifierLen = 0u;
        if (MCUXCLSPAKE2P_ROLE_PROVER == pCtx->role)
        {
            idProver      = pCtx->ownIdentity;
            idProverLen   = pCtx->ownIdentityLen;
            idVerifier    = pCtx->peerIdentity;
            idVerifierLen = pCtx->peerIdentityLen;
        }
        else if (MCUXCLSPAKE2P_ROLE_VERIFIER == pCtx->role)
        {
            idProver      = pCtx->peerIdentity;
            idProverLen   = pCtx->peerIdentityLen;
            idVerifier    = pCtx->ownIdentity;
            idVerifierLen = pCtx->ownIdentityLen;
        }
        else
        {
            MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_buildTranscript, MCUXCLSPAKE2P_STATUS_FAULT);
        }

        if (pCtx->contextSet)
        {
            MCUXCLSPAKE2P_STEP_OR_EXIT(mcuxClSpake2p_buildTranscript, mcuxClSpake2p_appendTranscriptElement,
                mcuxClSpake2p_appendTranscriptElement(&cursor, pEnd, pCtx->context, pCtx->contextLen));
        }
        MCUXCLSPAKE2P_STEP_OR_EXIT(mcuxClSpake2p_buildTranscript, mcuxClSpake2p_appendTranscriptElement,
            mcuxClSpake2p_appendTranscriptElement(&cursor, pEnd, idProver, idProverLen));
        MCUXCLSPAKE2P_STEP_OR_EXIT(mcuxClSpake2p_buildTranscript, mcuxClSpake2p_appendTranscriptElement,
            mcuxClSpake2p_appendTranscriptElement(&cursor, pEnd, idVerifier, idVerifierLen));
        MCUXCLSPAKE2P_STEP_OR_EXIT(mcuxClSpake2p_buildTranscript, mcuxClSpake2p_appendTranscriptElement,
            mcuxClSpake2p_appendTranscriptElement(&cursor, pEnd, mcuxClSpake2p_P256_M, sizeof(mcuxClSpake2p_P256_M)));
        MCUXCLSPAKE2P_STEP_OR_EXIT(mcuxClSpake2p_buildTranscript, mcuxClSpake2p_appendTranscriptElement,
            mcuxClSpake2p_appendTranscriptElement(&cursor, pEnd, mcuxClSpake2p_P256_N, sizeof(mcuxClSpake2p_P256_N)));
        MCUXCLSPAKE2P_STEP_OR_EXIT(mcuxClSpake2p_buildTranscript, mcuxClSpake2p_appendTranscriptElement,
            mcuxClSpake2p_appendTranscriptElement(&cursor, pEnd, pCtx->shareP, sizeof(pCtx->shareP)));
        MCUXCLSPAKE2P_STEP_OR_EXIT(mcuxClSpake2p_buildTranscript, mcuxClSpake2p_appendTranscriptElement,
            mcuxClSpake2p_appendTranscriptElement(&cursor, pEnd, pCtx->shareV, sizeof(pCtx->shareV)));
        MCUXCLSPAKE2P_STEP_OR_EXIT(mcuxClSpake2p_buildTranscript, mcuxClSpake2p_appendTranscriptElement,
            mcuxClSpake2p_appendTranscriptElement(&cursor, pEnd, pPointZ, MCUXCLSPAKE2P_P256_SIZE_POINT));
        MCUXCLSPAKE2P_STEP_OR_EXIT(mcuxClSpake2p_buildTranscript, mcuxClSpake2p_appendTranscriptElement,
            mcuxClSpake2p_appendTranscriptElement(&cursor, pEnd, pPointV, MCUXCLSPAKE2P_P256_SIZE_POINT));
        MCUXCLSPAKE2P_STEP_OR_EXIT(mcuxClSpake2p_buildTranscript, mcuxClSpake2p_appendTranscriptElement,
            mcuxClSpake2p_appendTranscriptElement(&cursor, pEnd, pCtx->w0, sizeof(pCtx->w0)));
    }
    else
#endif
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_buildTranscript, MCUXCLSPAKE2P_STATUS_FAULT);
    }

    *pTTLen = (uint32_t) (cursor - pTT);

    MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_buildTranscript, MCUXCLSPAKE2P_STATUS_OK);
}


/**********************************************************/
/* Confirmation-key / shared-key derivation                 */
/**********************************************************/

/**
 * @internal
 * @brief Runs one HKDF-SHA256(nil salt) derivation: @p inputKeyHandle, keyed
 *        by the raw bytes at @p pInputKey / @p inputKeyLen, expanded with
 *        @p pInfo / @p infoLen into @p outLen bytes at @p pOut.
 */
MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_hkdfExpand)
static MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_hkdfExpand(
    mcuxClSession_Handle_t session,
    const uint8_t *pInputKey,
    uint32_t inputKeyLen,
    const uint8_t *pInfo,
    uint32_t infoLen,
    uint8_t *pOut,
    uint32_t outLen
)
{
    MCUX_CSSL_FP_FUNCTION_ENTRY(mcuxClSpake2p_hkdfExpand);

    MCUXCLSPAKE2P_DECLARE_KEY_HANDLE(inputKeyHandle);
    MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_hkdfExpand, mcuxClKey_init, MCUXCLKEY_STATUS_OK,
        mcuxClKey_init(session, inputKeyHandle, mcuxClKey_Type_Hmac_variableLength,
                       (const uint8_t *)pInputKey, inputKeyLen));

    MCUXCLSPAKE2P_DECLARE_KEY_HANDLE(outputKeyHandle);
    MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_hkdfExpand, mcuxClKey_init, MCUXCLKEY_STATUS_OK,
        mcuxClKey_init(session, outputKeyHandle, mcuxClKey_Type_Hmac_variableLength, (const uint8_t *)pOut, outLen));

    ALIGNED uint8_t hmacModeDescBuffer[MCUXCLHMAC_HMAC_MODE_DESCRIPTOR_SIZE];
    MCUX_CSSL_ANALYSIS_START_PATTERN_REINTERPRET_MEMORY_OF_OPAQUE_TYPES()
    mcuxClMac_CustomMode_t hmacSha256 = (mcuxClMac_CustomMode_t) hmacModeDescBuffer;
    MCUX_CSSL_ANALYSIS_STOP_PATTERN_REINTERPRET_MEMORY_OF_OPAQUE_TYPES()
    MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_hkdfExpand, mcuxClHmac_createHmacMode, MCUXCLMAC_STATUS_OK,
        mcuxClHmac_createHmacMode(hmacSha256, mcuxClHash_Algorithm_Sha256));

    ALIGNED uint8_t derivationModeDescBuffer[MCUXCLKEY_DERIVATION_MODE_DESCRIPTOR_SIZE];
    MCUX_CSSL_ANALYSIS_START_PATTERN_REINTERPRET_MEMORY_OF_OPAQUE_TYPES()
    mcuxClKey_DerivationMode_t *pDerivationMode = (mcuxClKey_DerivationMode_t *) derivationModeDescBuffer;
    MCUX_CSSL_ANALYSIS_STOP_PATTERN_REINTERPRET_MEMORY_OF_OPAQUE_TYPES()
    MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_hkdfExpand, mcuxClKey_Derivation_ModeConstructor_HKDF, MCUXCLKEY_STATUS_OK,
        mcuxClKey_Derivation_ModeConstructor_HKDF(pDerivationMode, mcuxClKey_DerivationAlgorithm_HKDF, hmacSha256, 0u));

    MCUXCLBUFFER_INIT_RO(infoBuf,  session, pInfo, infoLen);
    MCUXCLBUFFER_INIT_RO(saltBuf,  session, NULL, 0u);
    mcuxClKey_DerivationInput_t inputs[] = {
        { .input = infoBuf, .size = infoLen },
        { .input = saltBuf, .size = 0u }
    };

    MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_hkdfExpand, mcuxClKey_derivation, MCUXCLKEY_STATUS_OK,
        mcuxClKey_derivation(session, pDerivationMode, inputKeyHandle, inputs, 2u, outputKeyHandle));

    MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_hkdfExpand, MCUXCLSPAKE2P_STATUS_OK);
}

MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_deriveKeySchedule)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_deriveKeySchedule(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx,
    mcuxClSpake2p_Schedule_t schedule,
    mcuxClSpake2p_MacKind_t mac,
    const uint8_t *pTT,
    uint32_t ttLen
)
{
    MCUX_CSSL_FP_FUNCTION_ENTRY(mcuxClSpake2p_deriveKeySchedule);

    /* digest (K_main / Ka||Ke / CK||SK) and confirmationKeys (the derived
     * confirm-key halves) are secret intermediates; every early exit below
     * wipes both explicitly before returning. */
    ALIGNED uint8_t digest[MCUXCLHASH_OUTPUT_SIZE_SHA_256];
    const uint32_t confirmKeySize = mcuxClSpake2p_confirmKeySize(schedule, mac);
    ALIGNED uint8_t confirmationKeys[2u * MCUXCLHASH_OUTPUT_SIZE_SHA_256];

    uint32_t digestLen = 0u;
    MCUXCLBUFFER_INIT_RO(ttBuf,     session, pTT, ttLen);
    MCUXCLBUFFER_INIT(   digestBuf, session, digest, sizeof(digest));
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClHash_compute));
    MCUX_CSSL_FP_FUNCTION_CALL(retHash,
        mcuxClHash_compute(session, mcuxClHash_Algorithm_Sha256, ttBuf, ttLen, digestBuf, &digestLen));
    if ((MCUXCLHASH_STATUS_OK != retHash) || (sizeof(digest) != digestLen))
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(digest, sizeof(digest));
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(confirmationKeys, sizeof(confirmationKeys));
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_deriveKeySchedule, MCUXCLSPAKE2P_STATUS_FAULT);
    }

#if defined(MCUXCL_FEATURE_SPAKE2P_VARIANT_RFC9383)
    if (MCUXCLSPAKE2P_SCHEDULE_RFC9383 == schedule)
    {
        /* [RFC9383] section 3.4: K_main = digest (32B, used directly as HKDF
         * IKM); K_confirmP||K_confirmV = HKDF(nil, K_main, "ConfirmationKeys",
         * 2*confirmKeySize); K_shared = HKDF(nil, K_main, "SharedKey", sharedKeySize). */
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSpake2p_hkdfExpand));
        MCUX_CSSL_FP_FUNCTION_CALL(retKdf1,
            mcuxClSpake2p_hkdfExpand(session, digest, sizeof(digest),
                                    s_infoConfirmationKeys, sizeof(s_infoConfirmationKeys),
                                    confirmationKeys, 2u * confirmKeySize));
        if (MCUXCLSPAKE2P_STATUS_OK != retKdf1)
        {
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(digest, sizeof(digest));
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(confirmationKeys, sizeof(confirmationKeys));
            MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_deriveKeySchedule, retKdf1);
        }
        uint32_t sharedKeySize = mcuxClSpake2p_sharedKeySize(schedule);
        if (0u == sharedKeySize)
        {
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(digest, sizeof(digest));
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(confirmationKeys, sizeof(confirmationKeys));
            MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_deriveKeySchedule, MCUXCLSPAKE2P_STATUS_FAULT);
        }
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSpake2p_hkdfExpand));
        MCUX_CSSL_FP_FUNCTION_CALL(retKdf2,
            mcuxClSpake2p_hkdfExpand(session, digest, sizeof(digest),
                                    s_infoSharedKey, sizeof(s_infoSharedKey),
                                    pCtx->sharedKey, sharedKeySize));
        if (MCUXCLSPAKE2P_STATUS_OK != retKdf2)
        {
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(digest, sizeof(digest));
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(confirmationKeys, sizeof(confirmationKeys));
            MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_deriveKeySchedule, retKdf2);
        }
    }
    else
#endif
#if defined(MCUXCL_FEATURE_SPAKE2P_VARIANT_MATTER)
    if (MCUXCLSPAKE2P_SCHEDULE_MATTER == schedule)
    {
        /* draft-02 section 4 / [MATTER] section 3.10.4: Ka||Ke = digest
         * (16B each); KcA||KcB = HKDF(nil, Ka, "ConfirmationKeys", 32); Ke is
         * output directly, with no further KDF step. */
        const uint8_t *pKa = digest;
        const uint8_t *pKe = digest + MCUXCLSPAKE2P_SIZE_HALF_SHA256;
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSpake2p_hkdfExpand));
        MCUX_CSSL_FP_FUNCTION_CALL(retKdf,
            mcuxClSpake2p_hkdfExpand(session, pKa, MCUXCLSPAKE2P_SIZE_HALF_SHA256,
                                    s_infoConfirmationKeys, sizeof(s_infoConfirmationKeys),
                                    confirmationKeys, 2u * confirmKeySize));
        if (MCUXCLSPAKE2P_STATUS_OK != retKdf)
        {
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(digest, sizeof(digest));
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(confirmationKeys, sizeof(confirmationKeys));
            MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_deriveKeySchedule, retKdf);
        }
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxCsslMemory_Copy));
        MCUX_CSSL_FP_FUNCTION_CALL(retCopyKe,
            mcuxCsslMemory_Copy(
                MCUX_CSSL_PI_PROTECT(pKe, pCtx->sharedKey, sizeof(pCtx->sharedKey), MCUXCLSPAKE2P_SIZE_HALF_SHA256),
                pKe, pCtx->sharedKey, sizeof(pCtx->sharedKey), MCUXCLSPAKE2P_SIZE_HALF_SHA256));
        if (MCUXCSSLMEMORY_STATUS_OK != retCopyKe)
        {
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(digest, sizeof(digest));
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(confirmationKeys, sizeof(confirmationKeys));
            MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_deriveKeySchedule, MCUXCLSPAKE2P_STATUS_FAULT);
        }
    }
    else
#endif
#if defined(MCUXCL_FEATURE_SPAKE2P_VARIANT_CCC)
    if (MCUXCLSPAKE2P_SCHEDULE_CCC == schedule)
    {
        /* [CCC] section 18.1: CK||SK = digest (16B each, digest here is K).
         * section 18.4 Listing 18-6: K1||K2 = HKDF(CK, "ConfirmationKeys" ||
         * pCtx->context[0..contextLen), 32) - context holds the TLV 5Bh/5Ch
         * bytes recorded by mcuxClSpake2p_setContext for this variant, NOT
         * transcript data (CCC's transcript has no context field). */
        const uint8_t *pCK = digest;
        const uint8_t *pSK = digest + MCUXCLSPAKE2P_SIZE_HALF_SHA256;

        ALIGNED uint8_t infoBuffer[sizeof(s_infoConfirmationKeys) + MCUXCLSPAKE2P_MAX_CONTEXT_SIZE];
        const uint8_t *pInfoLiteral = s_infoConfirmationKeys;
        uint32_t infoLiteralLen = (uint32_t) sizeof(s_infoConfirmationKeys);
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxCsslMemory_Copy));
        MCUX_CSSL_FP_FUNCTION_CALL(retCopyLiteral,
            mcuxCsslMemory_Copy(
                MCUX_CSSL_PI_PROTECT(
                pInfoLiteral, infoBuffer, sizeof(infoBuffer), infoLiteralLen),
                pInfoLiteral, infoBuffer, sizeof(infoBuffer), infoLiteralLen));
        if (MCUXCSSLMEMORY_STATUS_OK != retCopyLiteral)
        {
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(digest, sizeof(digest));
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(confirmationKeys, sizeof(confirmationKeys));
            MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_deriveKeySchedule, MCUXCLSPAKE2P_STATUS_FAULT);
        }

        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxCsslMemory_Copy));
        MCUX_CSSL_FP_FUNCTION_CALL(retCopyCtx,
            mcuxCsslMemory_Copy(
                MCUX_CSSL_PI_PROTECT(
                pCtx->context, infoBuffer + infoLiteralLen, sizeof(infoBuffer) - infoLiteralLen, pCtx->contextLen),
                pCtx->context, infoBuffer + infoLiteralLen, sizeof(infoBuffer) - infoLiteralLen, pCtx->contextLen));
        if (MCUXCSSLMEMORY_STATUS_OK != retCopyCtx)
        {
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(digest, sizeof(digest));
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(confirmationKeys, sizeof(confirmationKeys));
            MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_deriveKeySchedule, MCUXCLSPAKE2P_STATUS_FAULT);
        }

        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSpake2p_hkdfExpand));
        MCUX_CSSL_FP_FUNCTION_CALL(retKdf,
            mcuxClSpake2p_hkdfExpand(session, pCK, MCUXCLSPAKE2P_SIZE_HALF_SHA256,
                                    infoBuffer, infoLiteralLen + pCtx->contextLen,
                                    confirmationKeys, 2u * confirmKeySize));
        if (MCUXCLSPAKE2P_STATUS_OK != retKdf)
        {
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(digest, sizeof(digest));
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(confirmationKeys, sizeof(confirmationKeys));
            MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_deriveKeySchedule, retKdf);
        }

        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxCsslMemory_Copy));
        MCUX_CSSL_FP_FUNCTION_CALL(retCopyCk,
            mcuxCsslMemory_Copy(
                MCUX_CSSL_PI_PROTECT(pCK, pCtx->sharedKey, sizeof(pCtx->sharedKey), MCUXCLSPAKE2P_SIZE_HALF_SHA256),
                pCK, pCtx->sharedKey, sizeof(pCtx->sharedKey), MCUXCLSPAKE2P_SIZE_HALF_SHA256));
        if (MCUXCSSLMEMORY_STATUS_OK != retCopyCk)
        {
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(digest, sizeof(digest));
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(confirmationKeys, sizeof(confirmationKeys));
            MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_deriveKeySchedule, MCUXCLSPAKE2P_STATUS_FAULT);
        }
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxCsslMemory_Copy));
        MCUX_CSSL_FP_FUNCTION_CALL(retCopySk,
            mcuxCsslMemory_Copy(
                MCUX_CSSL_PI_PROTECT(pSK, pCtx->sharedKey + MCUXCLSPAKE2P_SIZE_HALF_SHA256,
                                     sizeof(pCtx->sharedKey) - MCUXCLSPAKE2P_SIZE_HALF_SHA256, MCUXCLSPAKE2P_SIZE_HALF_SHA256),
                pSK, pCtx->sharedKey + MCUXCLSPAKE2P_SIZE_HALF_SHA256,
                sizeof(pCtx->sharedKey) - MCUXCLSPAKE2P_SIZE_HALF_SHA256, MCUXCLSPAKE2P_SIZE_HALF_SHA256));
        if (MCUXCSSLMEMORY_STATUS_OK != retCopySk)
        {
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(digest, sizeof(digest));
            MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
            MCUXCLMEMORY_FP_MEMORY_CLEAR(confirmationKeys, sizeof(confirmationKeys));
            MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_deriveKeySchedule, MCUXCLSPAKE2P_STATUS_FAULT);
        }
    }
    else
#endif
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(digest, sizeof(digest));
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(confirmationKeys, sizeof(confirmationKeys));
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_deriveKeySchedule, MCUXCLSPAKE2P_STATUS_FAULT);
    }

    uint32_t sharedKeyLen = mcuxClSpake2p_sharedKeySize(schedule);
    if (0u == sharedKeyLen)
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(digest, sizeof(digest));
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(confirmationKeys, sizeof(confirmationKeys));
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_deriveKeySchedule, MCUXCLSPAKE2P_STATUS_FAULT);
    }
    pCtx->sharedKeyLen = sharedKeyLen;

    /* Store the confirmation-key halves under their ROLE, resolving the
     * schedule-dependent half<->role inversion exactly once (see the
     * "IMPORTANT" comment above). */
    const uint8_t *pFirstHalf  = confirmationKeys;
    const uint8_t *pSecondHalf = confirmationKeys + confirmKeySize;
    const uint8_t *pProverHalf   = (MCUXCLSPAKE2P_SCHEDULE_CCC == schedule) ? pSecondHalf : pFirstHalf;
    const uint8_t *pVerifierHalf = (MCUXCLSPAKE2P_SCHEDULE_CCC == schedule) ? pFirstHalf  : pSecondHalf;

    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxCsslMemory_Copy));
    MCUX_CSSL_FP_FUNCTION_CALL(retCopyProver,
        mcuxCsslMemory_Copy(
            MCUX_CSSL_PI_PROTECT(pProverHalf, pCtx->confirmKeyProver, sizeof(pCtx->confirmKeyProver), confirmKeySize),
            pProverHalf, pCtx->confirmKeyProver, sizeof(pCtx->confirmKeyProver), confirmKeySize));
    if (MCUXCSSLMEMORY_STATUS_OK != retCopyProver)
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(digest, sizeof(digest));
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(confirmationKeys, sizeof(confirmationKeys));
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_deriveKeySchedule, MCUXCLSPAKE2P_STATUS_FAULT);
    }
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxCsslMemory_Copy));
    MCUX_CSSL_FP_FUNCTION_CALL(retCopyVerifier,
        mcuxCsslMemory_Copy(
            MCUX_CSSL_PI_PROTECT(pVerifierHalf, pCtx->confirmKeyVerifier, sizeof(pCtx->confirmKeyVerifier), confirmKeySize),
            pVerifierHalf, pCtx->confirmKeyVerifier, sizeof(pCtx->confirmKeyVerifier), confirmKeySize));
    if (MCUXCSSLMEMORY_STATUS_OK != retCopyVerifier)
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(digest, sizeof(digest));
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(confirmationKeys, sizeof(confirmationKeys));
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_deriveKeySchedule, MCUXCLSPAKE2P_STATUS_FAULT);
    }

    /* digest and confirmationKeys wiped unconditionally on the success path too. */
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
    MCUXCLMEMORY_FP_MEMORY_CLEAR(digest, sizeof(digest));
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
    MCUXCLMEMORY_FP_MEMORY_CLEAR(confirmationKeys, sizeof(confirmationKeys));

    MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_deriveKeySchedule, MCUXCLSPAKE2P_STATUS_OK);
}


/**********************************************************/
/* Key confirmation MAC                                     */
/**********************************************************/

MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_computeConfirmMac)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_computeConfirmMac(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_MacKind_t mac,
    const uint8_t *pKey,
    uint32_t keyLen,
    const uint8_t *pMsg,
    uint32_t msgLen,
    uint8_t *pOut,
    uint32_t *pOutLen
)
{
    MCUX_CSSL_FP_FUNCTION_ENTRY(mcuxClSpake2p_computeConfirmMac);

    MCUXCLSPAKE2P_DECLARE_KEY_HANDLE(keyHandle);
    ALIGNED uint8_t modeDescBuffer[MCUXCLHMAC_HMAC_MODE_DESCRIPTOR_SIZE];
    MCUX_CSSL_ANALYSIS_START_PATTERN_REINTERPRET_MEMORY_OF_OPAQUE_TYPES()
    mcuxClMac_CustomMode_t hmacMode = (mcuxClMac_CustomMode_t) modeDescBuffer;
    MCUX_CSSL_ANALYSIS_STOP_PATTERN_REINTERPRET_MEMORY_OF_OPAQUE_TYPES()

    if (MCUXCLSPAKE2P_MAC_HMAC_SHA256 == mac)
    {
        MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_computeConfirmMac, mcuxClKey_init, MCUXCLKEY_STATUS_OK,
            mcuxClKey_init(session, keyHandle, mcuxClKey_Type_Hmac_variableLength, (const uint8_t *)pKey, keyLen));

        MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_computeConfirmMac, mcuxClHmac_createHmacMode, MCUXCLMAC_STATUS_OK,
            mcuxClHmac_createHmacMode(hmacMode, mcuxClHash_Algorithm_Sha256));
    }
    else
    {
        MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_computeConfirmMac, mcuxClKey_init, MCUXCLKEY_STATUS_OK,
            mcuxClKey_init(session, keyHandle, mcuxClKey_Type_Aes128, (const uint8_t *)pKey, keyLen));
    }

    /* mode is determined solely by mac, decided once here to avoid
     * reassigning a variable of the (const-qualified) mcuxClMac_Mode_t type. */
    mcuxClMac_Mode_t mode = (MCUXCLSPAKE2P_MAC_HMAC_SHA256 == mac) ? hmacMode : mcuxClMac_Mode_CMAC;

    MCUXCLBUFFER_INIT_RO(msgBuf,  session, pMsg, msgLen);
    MCUXCLBUFFER_INIT(  outBuf,   session, pOut, MCUXCLSPAKE2P_SIZE_CONFIRM(mac));
    MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_computeConfirmMac, mcuxClMac_compute, MCUXCLMAC_STATUS_OK,
        mcuxClMac_compute(session, keyHandle, mode, msgBuf, msgLen, outBuf, pOutLen));

    if (MCUXCLSPAKE2P_SIZE_CONFIRM(mac) != *pOutLen)
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_computeConfirmMac, MCUXCLSPAKE2P_STATUS_FAULT);
    }

    MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_computeConfirmMac, MCUXCLSPAKE2P_STATUS_OK);
}


/**********************************************************/
/* Key schedule orchestration (run-once per operation)      */
/**********************************************************/

/**
 * @internal
 * @brief Computes Z/V, the transcript and the key schedule, and stores the
 *        results into @p pCtx, unless this has already happened for the
 *        current operation.
 *
 * mcuxClSpake2p_generateConfirm and mcuxClSpake2p_verifyConfirm both need the
 * key schedule available before they can do their own (generate vs. verify)
 * work; whichever of the two is called first runs this, the other reuses the
 * already-populated pCtx->confirmKeyProver / confirmKeyVerifier / sharedKey.
 *
 * Idempotent via pCtx->keyScheduleReady: the first call (from whichever of
 * generateConfirm/verifyConfirm runs first) does the work and sets it; the
 * second call short-circuits to MCUXCLSPAKE2P_STATUS_OK without recomputing
 * anything.
 */
MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_ensureKeySchedule)
static MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_ensureKeySchedule(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx,
    mcuxClSpake2p_Schedule_t schedule,
    mcuxClSpake2p_MacKind_t mac
)
{
    MCUX_CSSL_FP_FUNCTION_ENTRY(mcuxClSpake2p_ensureKeySchedule);

    if (pCtx->keyScheduleReady)
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_ensureKeySchedule, MCUXCLSPAKE2P_STATUS_OK);
    }

    ALIGNED uint8_t pointZ[MCUXCLSPAKE2P_P256_SIZE_POINT];
    ALIGNED uint8_t pointV[MCUXCLSPAKE2P_P256_SIZE_POINT];

    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSpake2p_computeSharedPoints));
    MCUX_CSSL_FP_FUNCTION_CALL(retPoints,
        mcuxClSpake2p_computeSharedPoints(session, pCtx, pointZ, pointV));
    if (MCUXCLSPAKE2P_STATUS_OK != retPoints)
    {
        /* pointZ/pointV may be partially written. */
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(pointZ, sizeof(pointZ));
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(pointV, sizeof(pointV));
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_ensureKeySchedule, retPoints);
    }

    ALIGNED uint8_t transcript[MCUXCLSPAKE2P_MAX_TRANSCRIPT_SIZE];
    uint32_t transcriptLen = 0u;

    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSpake2p_buildTranscript));
    MCUX_CSSL_FP_FUNCTION_CALL(retTranscript,
        mcuxClSpake2p_buildTranscript(pCtx, schedule, pointZ, pointV, transcript, &transcriptLen));
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
    MCUXCLMEMORY_FP_MEMORY_CLEAR(pointZ, sizeof(pointZ));
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
    MCUXCLMEMORY_FP_MEMORY_CLEAR(pointV, sizeof(pointV));
    if (MCUXCLSPAKE2P_STATUS_OK != retTranscript)
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(transcript, sizeof(transcript));
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_ensureKeySchedule, retTranscript);
    }

    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSpake2p_deriveKeySchedule));
    MCUX_CSSL_FP_FUNCTION_CALL(retDerive,
        mcuxClSpake2p_deriveKeySchedule(session, pCtx, schedule, mac, transcript, transcriptLen));
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
    MCUXCLMEMORY_FP_MEMORY_CLEAR(transcript, sizeof(transcript));
    if (MCUXCLSPAKE2P_STATUS_OK != retDerive)
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_ensureKeySchedule, retDerive);
    }

    pCtx->keyScheduleReady = true;

    MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_ensureKeySchedule, MCUXCLSPAKE2P_STATUS_OK);
}


/**********************************************************/
/* Public API                                               */
/**********************************************************/

MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_generateConfirm)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_generateConfirm(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx,
    uint8_t *pOut,
    uint32_t *pOutLen
)
{
    MCUX_CSSL_FP_FUNCTION_ENTRY(mcuxClSpake2p_generateConfirm);

    if ((session == NULL) || (pCtx == NULL) || (pOut == NULL) || (pOutLen == NULL))
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_generateConfirm, MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);
    }

    /* [RFC9383] section 3.1/3.3, [MATTER] section 4.13.1.2 and [CCC] section
     * 18.1 all mandate a verifier-first confirmation exchange: the verifier's
     * confirmation value must be generated - and, by the peer, verified -
     * before the prover is allowed to generate its own. Enforced per-role
     * below, matching the two sequences documented at #mcuxClSpake2p_Phase_t. */
    bool phaseOk;
    if (MCUXCLSPAKE2P_ROLE_VERIFIER == pCtx->role)
    {
        /* Verifier generates first. */
        phaseOk = (MCUXCLSPAKE2P_PHASE_SHARES_EXCHANGED == pCtx->phase);
    }
    else if (MCUXCLSPAKE2P_ROLE_PROVER == pCtx->role)
    {
        /* Prover generates only after having verified the verifier's value. */
        phaseOk = (MCUXCLSPAKE2P_PHASE_CONFIRM_VERIFIED == pCtx->phase);
    }
    else
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(pCtx, sizeof(*pCtx));
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_generateConfirm, MCUXCLSPAKE2P_STATUS_FAULT);
    }

    if (!phaseOk)
    {
        /* Nothing terminal here - a usage-order error the caller can retry. */
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_generateConfirm, MCUXCLSPAKE2P_STATUS_INVALID_STATE);
    }

    /* Reaching MCUXCLSPAKE2P_PHASE_COMPLETE wipes the spent secrets
     * (mcuxClSpake2p_wipeSpentSecrets); any terminal failure clears the whole
     * context, which leaves it UNINITIALIZED so that no later call can proceed.
     * INVALID_PARAMS/INVALID_STATE are caller-retryable and spend nothing. */
    mcuxClSpake2p_Schedule_t schedule = MCUXCLSPAKE2P_SCHEDULE_RFC9383;
    mcuxClSpake2p_MacKind_t mac = MCUXCLSPAKE2P_MAC_HMAC_SHA256;
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSpake2p_resolveVariant));
    MCUX_CSSL_FP_FUNCTION_CALL(retVariant,
        mcuxClSpake2p_resolveVariant(pCtx->variant, &schedule, &mac));
    /* resolveVariant only ever returns OK or NOT_SUPPORTED - both already
     * exactly the statuses this function needs to propagate; NOT_SUPPORTED
     * is terminal, so it spends the long-lived secrets like any other
     * terminal failure. */
    if (MCUXCLSPAKE2P_STATUS_OK != retVariant)
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(pCtx, sizeof(*pCtx));
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_generateConfirm, retVariant);
    }

    if (*pOutLen < MCUXCLSPAKE2P_SIZE_CONFIRM(mac))
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_generateConfirm, MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);
    }

    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSpake2p_ensureKeySchedule));
    MCUX_CSSL_FP_FUNCTION_CALL(retSchedule,
        mcuxClSpake2p_ensureKeySchedule(session, pCtx, schedule, mac));
    if (MCUXCLSPAKE2P_STATUS_OK != retSchedule)
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(pCtx, sizeof(*pCtx));
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_generateConfirm, retSchedule);
    }

    /* Compute the local confirmation value over the PEER's share,
     * keyed with this side's own confirmation key. */
    const uint8_t *pKey = (MCUXCLSPAKE2P_ROLE_PROVER == pCtx->role) ? pCtx->confirmKeyProver : pCtx->confirmKeyVerifier;
    const uint8_t *pPeerShare = NULL;
    uint32_t peerShareLen = 0u;
    if (MCUXCLSPAKE2P_ROLE_PROVER == pCtx->role)
    {
        pPeerShare   = pCtx->shareV;
        peerShareLen = sizeof(pCtx->shareV);
    }
    else if (MCUXCLSPAKE2P_ROLE_VERIFIER == pCtx->role)
    {
        pPeerShare   = pCtx->shareP;
        peerShareLen = sizeof(pCtx->shareP);
    }
    else
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(pCtx, sizeof(*pCtx));
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_generateConfirm, MCUXCLSPAKE2P_STATUS_FAULT);
    }

    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSpake2p_computeConfirmMac));
    MCUX_CSSL_FP_FUNCTION_CALL(retMac,
        mcuxClSpake2p_computeConfirmMac(session, mac, pKey, mcuxClSpake2p_confirmKeySize(schedule, mac),
                                        pPeerShare, peerShareLen, pOut, pOutLen));
    if (MCUXCLSPAKE2P_STATUS_OK != retMac)
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(pCtx, sizeof(*pCtx));
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_generateConfirm, retMac);
    }

    bool reachedComplete = (MCUXCLSPAKE2P_PHASE_CONFIRM_VERIFIED == pCtx->phase);
    pCtx->phase = reachedComplete ? MCUXCLSPAKE2P_PHASE_COMPLETE : MCUXCLSPAKE2P_PHASE_CONFIRM_GENERATED;

    if (reachedComplete)
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSpake2p_wipeSpentSecrets));
        MCUX_CSSL_FP_FUNCTION_CALL_VOID(mcuxClSpake2p_wipeSpentSecrets(pCtx));
    }

    MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_generateConfirm, MCUXCLSPAKE2P_STATUS_OK);
}

MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_verifyConfirm)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_verifyConfirm(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx,
    const uint8_t *pIn,
    uint32_t inLen
)
{
    MCUX_CSSL_FP_FUNCTION_ENTRY(mcuxClSpake2p_verifyConfirm);

    if ((session == NULL) || (pCtx == NULL) || ((pIn == NULL) && (inLen != 0u)))
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_verifyConfirm, MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);
    }

    /* Symmetric to mcuxClSpake2p_generateConfirm's ordering enforcement: see
     * the comment there and #mcuxClSpake2p_Phase_t for the mandated
     * per-role sequences. */
    bool phaseOk;
    if (MCUXCLSPAKE2P_ROLE_PROVER == pCtx->role)
    {
        /* Prover verifies first. */
        phaseOk = (MCUXCLSPAKE2P_PHASE_SHARES_EXCHANGED == pCtx->phase);
    }
    else if (MCUXCLSPAKE2P_ROLE_VERIFIER == pCtx->role)
    {
        /* Verifier verifies only after having generated its own value. */
        phaseOk = (MCUXCLSPAKE2P_PHASE_CONFIRM_GENERATED == pCtx->phase);
    }
    else
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(pCtx, sizeof(*pCtx));
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_verifyConfirm, MCUXCLSPAKE2P_STATUS_FAULT);
    }

    if (!phaseOk)
    {
        /* Nothing terminal here - a usage-order error the caller can retry. */
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_verifyConfirm, MCUXCLSPAKE2P_STATUS_INVALID_STATE);
    }

    /* Reaching MCUXCLSPAKE2P_PHASE_COMPLETE wipes the spent secrets
     * (mcuxClSpake2p_wipeSpentSecrets); any terminal failure (CONFIRM_FAILED included) clears the whole
     * context, which leaves it UNINITIALIZED so that no later call can proceed.
     * INVALID_PARAMS/INVALID_STATE are caller-retryable and spend nothing. */
    mcuxClSpake2p_Schedule_t schedule = MCUXCLSPAKE2P_SCHEDULE_RFC9383;
    mcuxClSpake2p_MacKind_t mac = MCUXCLSPAKE2P_MAC_HMAC_SHA256;
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSpake2p_resolveVariant));
    MCUX_CSSL_FP_FUNCTION_CALL(retVariant,
        mcuxClSpake2p_resolveVariant(pCtx->variant, &schedule, &mac));
    if (MCUXCLSPAKE2P_STATUS_OK != retVariant)
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(pCtx, sizeof(*pCtx));
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_verifyConfirm, retVariant);
    }

    if (MCUXCLSPAKE2P_SIZE_CONFIRM(mac) != inLen)
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_verifyConfirm, MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);
    }

    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSpake2p_ensureKeySchedule));
    MCUX_CSSL_FP_FUNCTION_CALL(retSchedule,
        mcuxClSpake2p_ensureKeySchedule(session, pCtx, schedule, mac));
    if (MCUXCLSPAKE2P_STATUS_OK != retSchedule)
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(pCtx, sizeof(*pCtx));
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_verifyConfirm, retSchedule);
    }

    /* Recompute the expected confirmation value over the LOCAL share (the
     * opposite selection from generateConfirm, since the peer authenticates
     * our own share), keyed with the confirmation key of the PEER's role. */
    const uint8_t *pKey = (MCUXCLSPAKE2P_ROLE_PROVER == pCtx->role) ? pCtx->confirmKeyVerifier : pCtx->confirmKeyProver;

    const uint8_t *pLocalShare = NULL;
    uint32_t localShareLen = 0u;
    if (MCUXCLSPAKE2P_ROLE_PROVER == pCtx->role)
    {
        pLocalShare   = pCtx->shareP;
        localShareLen = sizeof(pCtx->shareP);
    }
    else if (MCUXCLSPAKE2P_ROLE_VERIFIER == pCtx->role)
    {
        pLocalShare   = pCtx->shareV;
        localShareLen = sizeof(pCtx->shareV);
    }
    else
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(pCtx, sizeof(*pCtx));
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_verifyConfirm, MCUXCLSPAKE2P_STATUS_FAULT);
    }

    ALIGNED uint8_t expected[MCUXCLSPAKE2P_MAX_SIZE_CONFIRM];
    uint32_t expectedLen = 0u;
    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSpake2p_computeConfirmMac));
    MCUX_CSSL_FP_FUNCTION_CALL(retMac,
        mcuxClSpake2p_computeConfirmMac(session, mac, pKey, mcuxClSpake2p_confirmKeySize(schedule, mac),
                                        pLocalShare, localShareLen, expected, &expectedLen));
    if (MCUXCLSPAKE2P_STATUS_OK != retMac)
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(expected, sizeof(expected));
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(pCtx, sizeof(*pCtx));
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_verifyConfirm, retMac);
    }

    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxCsslMemory_SecureCompare));
    MCUX_CSSL_FP_FUNCTION_CALL(retCompare,
        mcuxCsslMemory_SecureCompare(
            MCUX_CSSL_PI_PROTECT(expected, pIn, expectedLen),
            expected, pIn, expectedLen));

    MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
    MCUXCLMEMORY_FP_MEMORY_CLEAR(expected, sizeof(expected));

    if (MCUXCSSLMEMORY_STATUS_NOT_EQUAL == retCompare)
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(pCtx, sizeof(*pCtx));
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_verifyConfirm, MCUXCLSPAKE2P_STATUS_CONFIRM_FAILED);
    }
    if (MCUXCSSLMEMORY_STATUS_EQUAL != retCompare)
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear));
        MCUXCLMEMORY_FP_MEMORY_CLEAR(pCtx, sizeof(*pCtx));
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_verifyConfirm, MCUXCLSPAKE2P_STATUS_FAULT);
    }

    bool reachedComplete = (MCUXCLSPAKE2P_PHASE_CONFIRM_GENERATED == pCtx->phase);
    pCtx->phase = reachedComplete ? MCUXCLSPAKE2P_PHASE_COMPLETE : MCUXCLSPAKE2P_PHASE_CONFIRM_VERIFIED;

    if (reachedComplete)
    {
        MCUX_CSSL_FP_EXPECT(MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSpake2p_wipeSpentSecrets));
        MCUX_CSSL_FP_FUNCTION_CALL_VOID(mcuxClSpake2p_wipeSpentSecrets(pCtx));
    }

    MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_verifyConfirm, MCUXCLSPAKE2P_STATUS_OK);
}

MCUX_CSSL_FP_FUNCTION_DEF(mcuxClSpake2p_getSharedKey)
MCUX_CSSL_FP_PROTECTED_TYPE(mcuxClSpake2p_Status_t) mcuxClSpake2p_getSharedKey(
    mcuxClSession_Handle_t session,
    mcuxClSpake2p_Context_t *pCtx,
    uint8_t *pOut,
    uint32_t *pOutLen
)
{
    MCUX_CSSL_FP_FUNCTION_ENTRY(mcuxClSpake2p_getSharedKey);
    if ((session == NULL) || (pCtx == NULL) || (pOut == NULL) || (pOutLen == NULL))
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_getSharedKey, MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);
    }

    if (MCUXCLSPAKE2P_PHASE_COMPLETE != pCtx->phase)
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_getSharedKey, MCUXCLSPAKE2P_STATUS_INVALID_STATE);
    }

    if (*pOutLen < pCtx->sharedKeyLen)
    {
        MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_getSharedKey, MCUXCLSPAKE2P_STATUS_INVALID_PARAMS);
    }

    MCUXCLSPAKE2P_STEP_LIB_OR_EXIT(mcuxClSpake2p_getSharedKey, mcuxCsslMemory_Copy, MCUXCSSLMEMORY_STATUS_OK,
        mcuxCsslMemory_Copy(
            MCUX_CSSL_PI_PROTECT(pCtx->sharedKey, pOut, pCtx->sharedKeyLen, pCtx->sharedKeyLen),
            pCtx->sharedKey, pOut, pCtx->sharedKeyLen, pCtx->sharedKeyLen));

    *pOutLen = pCtx->sharedKeyLen;

    MCUX_CSSL_FP_FUNCTION_EXIT(mcuxClSpake2p_getSharedKey, MCUXCLSPAKE2P_STATUS_OK);
}
