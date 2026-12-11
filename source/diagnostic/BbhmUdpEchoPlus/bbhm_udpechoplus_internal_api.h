/*
 * If not stated otherwise in this file or this component's Licenses.txt file the
 * following copyright and licenses apply:
 *
 * Copyright 2022 Deutsche Telekom AG
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
*/
/**********************************************************************

    module:	bbhm_udpechoplus_internal_api.h

        For Broadband Home Manager Model Implementation (BBHM),
        BroadWay Service Delivery System

    ---------------------------------------------------------------

    description:

        This header file contains the prototype definition for all
        the internal functions provided by the Bbhm UDP Echo Plus 
	Client Object.

    ---------------------------------------------------------------

    environment:

        platform independent

    ---------------------------------------------------------------

    author:

        Bin Zhu

    ---------------------------------------------------------------

    revision:

        06/22/2010    initial revision.

**********************************************************************/


#ifndef  _BBHM_UDPECHOPLUS_INTERNAL_API_
#define  _BBHM_UDPECHOPLUS_INTERNAL_API_


/***********************************************************
       FUNCTIONS IMPLEMENTED IN BBHM_UDPECHOPLUS_OPERATION.C
***********************************************************/

ANSC_STATUS
BbhmUdpEchoPlusEngage
    (
        ANSC_HANDLE                 hThisObject
    );

ANSC_STATUS
BbhmUdpEchoPlusCancel
    (
        ANSC_HANDLE                 hThisObject
    );


/***********************************************************
         FUNCTIONS IMPLEMENTED IN BBHM_UDPECHOPLUS_ACTION.C
***********************************************************/

ANSC_STATUS
BbhmUdpEchoPlusStartDiag
    (
        ANSC_HANDLE                 hThisObject
    );

ANSC_STATUS
BbhmUdpEchoPlusStopDiag
    (
        ANSC_HANDLE                 hThisObject
    );


ANSC_HANDLE
BbhmUdpEchoPlusGetResult
    (
        ANSC_HANDLE                 hThisObject
    );

ANSC_STATUS
BbhmUdpEchoPlusRetrieveResult
    (
        ANSC_HANDLE                 hThisObject
    );


ANSC_HANDLE
BbhmUdpEchoPlusGetConfig

    (
        ANSC_HANDLE                 hThisObject
    );

ANSC_STATUS
BbhmUdpEchoPlusSetConfig

    (
        ANSC_HANDLE                 hThisObject,
        ANSC_HANDLE                 hDslhDiagInfo
    );

ANSC_STATUS
BbhmUdpEchoPlusAddEchoEntry
    (
        ANSC_HANDLE                 hThisObject,
        ULONG                    test_gen_sn,
        ULONG test_resp_sn,
        ULONG test_resp_recv_timestamp,
        ULONG test_resp_reply_timestamp,
        ULONG test_resp_failure_count,
        BOOLEAN     test_resp_packet_success,
	BOOL        send_failed,
        ANSC_UNIVERSAL_TIME PacketSendTime,
        ANSC_UNIVERSAL_TIME PacketReceiveTime
    );

ANSC_STATUS
BbhmUdpEchoPlusPopEchoEntry
    (
        ANSC_HANDLE                 hThisObject
    );


ANSC_STATUS
BbhmUdpEchoPlusCalculateResult
    (
        ANSC_HANDLE                 hThisObject,
        ULONG                       Num
    );

ANSC_STATUS
BbhmUdpEchoPlusSetDiagState

    (
        ANSC_HANDLE                 hThisObject,
        ULONG                       ulDiagState
    );
#endif
