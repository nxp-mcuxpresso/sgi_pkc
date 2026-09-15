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
 * @file  mcuxClSpake2p_Constants.c
 * @brief SPAKE2+ group constants (the seed points M and N) and the
 *        mcuxClSpake2p_classifyKeyBlob entry point.
 *
 * This component assumes SPAKE2+ registration (deriving w0/w1/L from a
 * password) has already happened elsewhere, following [RFC9383] section 3.2 /
 * [MATTER] section 3.10 / [CCC] section 18.4, and that the caller provides the
 * result directly as one of the two PSA-compatible key blob formats:
 *
 *  - A key pair blob (w0 || w1), matching the export format of a PSA
 *    PSA_KEY_TYPE_SPAKE2P_KEY_PAIR key.
 *  - A public key blob (w0 || L), matching the export format of a PSA
 *    PSA_KEY_TYPE_SPAKE2P_PUBLIC_KEY key.
 *
 * See PSA Certified Crypto API 1.5, section 9.5.9 ("SPAKE2+ keys"), and
 * section 10.13.10 ("The SPAKE2+ protocol", "SPAKE2+ registration").
 */

#include <stdint.h>

#include <mcuxClSpake2p.h>
#include <internal/mcuxClSpake2p_Internal.h>


/**********************************************************/
/* Group constants                                         */
/**********************************************************/

/*
 * M and N, SEC1 uncompressed points on NIST P-256. [MATTER] section 3.10
 * cites the draft-02 SPAKE2+ document for these; [CCC]'s "SPAKE2+ Constant
 * Definitions" subsection (under section 18.1) cites the earlier
 * draft-bar-cfrg-spake2plus-00 per its own bibliography. Both specifications'
 * points decode to the same values (only the encoding on the page differs:
 * [MATTER] lists them compressed, [CCC] uncompressed; both verified to
 * decode identically, and identical to [RFC9383] section 4.16's P-256
 * values, when this component was designed) - the M/N constants have not
 * changed across SPAKE2+ draft revisions or the eventual RFC.
 * These points are specific to the SPAKE2+, so they must be kept here.
 */
const uint8_t mcuxClSpake2p_P256_M[MCUXCLSPAKE2P_P256_SIZE_POINT] =
{
    0x04u,
    0x88u, 0x6eu, 0x2fu, 0x97u, 0xacu, 0xe4u, 0x6eu, 0x55u,
    0xbau, 0x9du, 0xd7u, 0x24u, 0x25u, 0x79u, 0xf2u, 0x99u,
    0x3bu, 0x64u, 0xe1u, 0x6eu, 0xf3u, 0xdcu, 0xabu, 0x95u,
    0xafu, 0xd4u, 0x97u, 0x33u, 0x3du, 0x8fu, 0xa1u, 0x2fu,
    0x5fu, 0xf3u, 0x55u, 0x16u, 0x3eu, 0x43u, 0xceu, 0x22u,
    0x4eu, 0x0bu, 0x0eu, 0x65u, 0xffu, 0x02u, 0xacu, 0x8eu,
    0x5cu, 0x7bu, 0xe0u, 0x94u, 0x19u, 0xc7u, 0x85u, 0xe0u,
    0xcau, 0x54u, 0x7du, 0x55u, 0xa1u, 0x2eu, 0x2du, 0x20u
};

const uint8_t mcuxClSpake2p_P256_N[MCUXCLSPAKE2P_P256_SIZE_POINT] =
{
    0x04u,
    0xd8u, 0xbbu, 0xd6u, 0xc6u, 0x39u, 0xc6u, 0x29u, 0x37u,
    0xb0u, 0x4du, 0x99u, 0x7fu, 0x38u, 0xc3u, 0x77u, 0x07u,
    0x19u, 0xc6u, 0x29u, 0xd7u, 0x01u, 0x4du, 0x49u, 0xa2u,
    0x4bu, 0x4fu, 0x98u, 0xbau, 0xa1u, 0x29u, 0x2bu, 0x49u,
    0x07u, 0xd6u, 0x0au, 0xa6u, 0xbfu, 0xadu, 0xe4u, 0x50u,
    0x08u, 0xa6u, 0x36u, 0x33u, 0x7fu, 0x51u, 0x68u, 0xc6u,
    0x4du, 0x9bu, 0xd3u, 0x60u, 0x34u, 0x80u, 0x8cu, 0xd5u,
    0x64u, 0x49u, 0x0bu, 0x1eu, 0x65u, 0x6eu, 0xdbu, 0xe7u
};




