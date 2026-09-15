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
 * @file  mcuxClSpake2p.h
 * @brief Umbrella header for the mcuxClSpake2p component
 *
 * @defgroup mcuxClSpake2p mcuxClSpake2p
 * @brief SPAKE2+ augmented PAKE protocol.
 *
 * This component implements SPAKE2+ as required by:
 *  - [RFC9383]  SPAKE2+, an Augmented Password-Authenticated Key Exchange (PAKE) Protocol, IETF RFC 9383.
 *  - [MATTER]   Matter Specification, Version 1.2, MATTER_PAKE (draft-02 SPAKE2+).
 *  - [CCC]      Car Connectivity Consortium Digital Key Technical Specification, section 18.
 *
 * It is designed to be usable standalone (see @ref mcuxClSpake2p_Functions) and
 * to be wrapped by a PSA Crypto PAKE driver, mirroring the operation sequence
 * of the PSA Crypto API (PSA Certified Crypto API specification, section 2.3,
 * "The SPAKE2+ protocol").
 *
 */

#ifndef MCUXCLSPAKE2P_H_
#define MCUXCLSPAKE2P_H_

#include <mcuxClSpake2p_Types.h>
#include <mcuxClSpake2p_Functions.h>

#endif /* MCUXCLSPAKE2P_H_ */
