/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

import org.apache.catalina.LifecycleException;
import org.apache.catalina.LifecycleState;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.net.SSLHostConfigCertificate.Type;

/**
 * A CRL configured on an OpenSSL (FFM) connector that cannot be loaded must be reported rather than only logged.
 * Otherwise the connector starts with CRL checking requested but no CRL loaded, and every revoked client certificate
 * is accepted.
 */
public class TestCrlLoadFailure extends TomcatBaseTest {

    private static final String FFM_IMPLEMENTATION = "org.apache.tomcat.util.net.openssl.panama.OpenSSLImplementation";

    /*
     * A well formed PEM block that does not contain a valid CRL.
     */
    private static final String INVALID_CRL =
            "-----BEGIN X509 CRL-----\n" + "bm90LWEtdmFsaWQtQ1JM\n" + "-----END X509 CRL-----\n";


    private void configureFfmConnector(String crlFile) {
        Tomcat tomcat = getTomcatInstance();
        Connector connector = tomcat.getConnector();
        Assume.assumeFalse("FFM is not used with the APR connector",
                connector.getProtocolHandlerClassName().contains("Apr"));
        TesterSupport.configureSSLImplementation(tomcat, FFM_IMPLEMENTATION, true);

        connector.setSecure(true);
        Assert.assertTrue(connector.setProperty("SSLEnabled", "true"));
        SSLHostConfig sslHostConfig = new SSLHostConfig();
        SSLHostConfigCertificate certificate = new SSLHostConfigCertificate(sslHostConfig, Type.RSA);
        // PEM certificate and key so that the CRL configuration code path is used
        certificate.setCertificateFile(new File(TesterSupport.LOCALHOST_RSA_CERT_PEM).getAbsolutePath());
        certificate.setCertificateKeyFile(new File(TesterSupport.LOCALHOST_RSA_KEY_PEM).getAbsolutePath());
        sslHostConfig.addCertificate(certificate);
        sslHostConfig.setCaCertificateFile(new File(TesterSupport.CA_CERT_PEM).getAbsolutePath());
        sslHostConfig.setCertificateRevocationListFile(crlFile);
        connector.addSslHostConfig(sslHostConfig);
    }


    @Test
    public void testValidCrlIsAccepted() throws Exception {
        configureFfmConnector(new File(TesterSupport.EMPTY_CRL).getAbsolutePath());

        Tomcat tomcat = getTomcatInstance();
        tomcat.start();

        Assert.assertEquals(LifecycleState.STARTED, tomcat.getConnector().getState());
    }


    @Test
    public void testInvalidCrlIsNotIgnored() throws Exception {
        File invalidCrl = File.createTempFile("invalid-crl-", ".pem", getTemporaryDirectory());
        addDeleteOnTearDown(invalidCrl);
        try (OutputStream os = new FileOutputStream(invalidCrl)) {
            os.write(INVALID_CRL.getBytes(StandardCharsets.US_ASCII));
        }

        configureFfmConnector(invalidCrl.getAbsolutePath());

        Tomcat tomcat = getTomcatInstance();
        try {
            tomcat.start();
        } catch (LifecycleException e) {
            // Expected. The CRL could not be loaded and the failure was reported.
            return;
        }
        Assert.assertNotEquals("Connector started with a CRL that could not be loaded", LifecycleState.STARTED,
                tomcat.getConnector().getState());
    }
}
