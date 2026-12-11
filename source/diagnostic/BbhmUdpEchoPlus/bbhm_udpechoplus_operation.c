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

    module:	bbhm_udpechoplus_operation.c

        For Broadband Home Manager Model Implementation (BBHM),
        BroadWay Service Delivery System

    ---------------------------------------------------------------

    description:

        This module implements the advanced operation functions
        of the Bbhm UDP Echo Plus Client Object.

        *   BbhmUdpEchoPlusEngage
        *   BbhmUdpEchoPlusCancel

    ---------------------------------------------------------------

    environment:

        platform independent

    ---------------------------------------------------------------

    author:

        Sruthi A S

    ---------------------------------------------------------------

    revision:

        02/14/2024    initial revision.

**********************************************************************/

#include "bbhm_udpechoplus_global.h"

/**********************************************************************

    caller:     owner of this object

    prototype:

        ANSC_STATUS
        BbhmUdpEchoPlusEngage
            (
                ANSC_HANDLE                 hThisObject
            );

    description:

        This function is called to engage the object activity.

    argument:   ANSC_HANDLE                 hThisObject
                This handle is actually the pointer of this object
                itself.

    return:     status of operation.

**********************************************************************/

ANSC_STATUS
BbhmUdpEchoPlusEngage
    (
        ANSC_HANDLE                 hThisObject
    )
{
    ANSC_STATUS            	returnStatus 	= ANSC_STATUS_SUCCESS;
    PBBHM_UDP_ECHOPLUS_OBJECT   pMyObject 	= (PBBHM_UDP_ECHOPLUS_OBJECT)hThisObject;

    if ( pMyObject->bActive )
    {
        return  ANSC_STATUS_SUCCESS;
    }

    pMyObject->bActive          	 = TRUE;

    return  returnStatus;
}


/**********************************************************************

    caller:     owner of this object

    prototype:

        ANSC_STATUS
        BbhmUdpEchoPlusCancel
            (
                ANSC_HANDLE                 hThisObject
            );

    description:

        This function is called to cancel the object activity.

    argument:   ANSC_HANDLE                 hThisObject
                This handle is actually the pointer of this object
                itself.

    return:     status of operation.

**********************************************************************/

ANSC_STATUS
BbhmUdpEchoPlusCancel
    (
        ANSC_HANDLE                 hThisObject
    )
{
    ANSC_STATUS            	returnStatus 	= ANSC_STATUS_SUCCESS;
    PBBHM_UDP_ECHOPLUS_OBJECT  	pMyObject 	= (PBBHM_UDP_ECHOPLUS_OBJECT)hThisObject;

    if ( pMyObject->bIsUdpEchoPlusDiagOn )
    {
       pMyObject->bIsUdpEchoPlusDiagOn = FALSE;
       pMyObject->bStopUdpEchoPlusDiag = TRUE;
    }


    if ( !pMyObject->bActive )
    {
        return  ANSC_STATUS_SUCCESS;
    }

    return  returnStatus;
}
