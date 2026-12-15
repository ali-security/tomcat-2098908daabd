/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.tomcat.websocket;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.buf.HexUtils;

/**
 * Regression tests for CVE-2026-42498. The DIGEST response generated for proxy
 * authentication must be calculated with the method of the request it
 * authenticates (CONNECT) and the request-target of that request, rather than
 * always using GET.
 */
public class TestDigestAuthenticatorMethod {

    private static final String USER = "user";
    private static final String PWD = "pwd";
    private static final String REALM = "proxy";
    private static final String NONCE = "abcdef0123456789";
    private static final String URI = "server.example:443";
    private static final String HEADER =
            "Digest realm=\"" + REALM + "\", nonce=\"" + NONCE + "\", qop=\"auth\", algorithm=MD5";


    @Test
    public void testConnectMethodUsedInDigest() throws Exception {
        DigestAuthenticator auth = new DigestAuthenticator();
        String authorization = auth.getAuthorization("CONNECT", URI, HEADER, USER, PWD, null);

        Map<String,String> params = auth.parseAuthenticateHeader(authorization);
        String response = params.get("response");
        String cnonce = params.get("cnonce");
        String nc = params.get("nc");
        Assert.assertNotNull(response);
        Assert.assertNotNull(cnonce);
        Assert.assertNotNull(nc);

        Assert.assertEquals(expected("CONNECT", cnonce, nc), response);
        Assert.assertNotEquals(expected("GET", cnonce, nc), response);
    }


    @Test
    public void testLegacyMethodDefaultsToGet() throws Exception {
        DigestAuthenticator auth = new DigestAuthenticator();
        String authorization = auth.getAuthorization(URI, HEADER, USER, PWD, null);

        Map<String,String> params = auth.parseAuthenticateHeader(authorization);
        Assert.assertEquals(expected("GET", params.get("cnonce"), params.get("nc")), params.get("response"));
    }


    @Test
    public void testNoOpaqueWhenNotProvided() throws Exception {
        DigestAuthenticator auth = new DigestAuthenticator();
        String authorization = auth.getAuthorization("CONNECT", URI, HEADER, USER, PWD, null);
        Assert.assertFalse(authorization, authorization.contains("opaque"));
    }


    private static String expected(String method, String cnonce, String nc) throws Exception {
        String ha1 = md5(USER + ":" + REALM + ":" + PWD);
        String ha2 = md5(method + ":" + URI);
        return md5(ha1 + ":" + NONCE + ":" + nc + ":" + cnonce + ":auth:" + ha2);
    }


    private static String md5(String value) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return HexUtils.toHexString(md.digest(value.getBytes(StandardCharsets.ISO_8859_1)));
    }
}
