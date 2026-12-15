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
package org.apache.coyote.http2;

import java.io.IOException;
import java.net.SocketException;
import java.net.SocketTimeoutException;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.connector.Connector;
import org.apache.tomcat.util.compat.JrePlatform;
import org.apache.tomcat.util.res.StringManager;

public class TestHttp2Section_3_5 extends Http2TestBase {

    private static final StringManager sm = StringManager.getManager(TestHttp2Section_3_5.class);

    @Test
    public void testNoConnectionPreface() throws Exception {
        enableHttp2();
        configureAndStartWebApplication();
        openClientConnection();
        doHttpUpgrade();

        // Server settings
        parser.readFrame();
        Assert.assertEquals("0-Settings-[3]-[200]\n" + "0-Settings-End\n", output.getTrace());
        output.clearTrace();

        // Should send client preface here. This will trigger an error.
        // Send two pings (2*(9+8)=34 bytes) as server looks for entire preface
        // of 24 bytes.
        sendPing();
        // Depending on timing, this ping may fail after the header has been
        // sent but before the ping body since:
        // 9 (ping 1 header) + 8 (ping 1 body) + 9 (ping 2 header) = 26 which
        // which is enough data for the server to determine that the preface is
        // invalid and close the connection. A subsequent attempt to send ping 2
        // body will fail.
        try {
            sendPing();
        } catch (IOException e) {
            // Ignore
        }

        // If the client preface had been valid, this would be an
        // acknowledgement. Of the settings. As the preface was invalid, it
        // should be a GOAWAY frame.
        try {
            parser.readFrame();
            Assert.assertTrue(output.getTrace(), output.getTrace().startsWith("0-Goaway-[1]-[1]-["));
        } catch (IOException ioe) {
            // Ignore
            // This is expected on some platforms and depends on timing. Once
            // the server closes the connection the client may see an exception
            // when trying to read the GOAWAY frame.
        }
    }


    /*
     * The connection preface must be followed by a SETTINGS frame. If it is followed by a frame of a different type
     * that is also larger than the maximum frame size, the (connection) frame size error must be reported rather than
     * being masked by the (stream) unexpected frame type error. If it is masked, the server tries to read a payload
     * larger than the maximum frame size and the connection is not closed.
     */
    @Test
    public void testConnectionPrefaceOversizedFrameHeaderOnly() throws Exception {
        doTestConnectionPrefaceOversizedFrame(false);
    }


    /*
     * As above but the client also sends enough of the payload to fill the buffer the server uses to read the payload
     * of the first frame. If the frame size error is masked, the server enters an endless read loop.
     */
    @Test
    public void testConnectionPrefaceOversizedFrameWithPayload() throws Exception {
        doTestConnectionPrefaceOversizedFrame(true);
    }


    private void doTestConnectionPrefaceOversizedFrame(boolean sendPayload) throws Exception {
        /*
         * Use a server read timeout that is longer than the client read timeout so a server that does not close the
         * connection is detected by a client read timeout.
         */
        enableHttp2(200, false, 60000, 10000, 25000, 5000, 5000);
        configureAndStartWebApplication();
        // Don't ACK the server settings else the ACK is sent before the client preface
        openClientConnection(false, false);
        doHttpUpgrade();

        // Server settings
        parser.readFrame();
        Assert.assertEquals("0-Settings-[3]-[200]\n" + "0-Settings-End\n", output.getTrace());
        output.clearTrace();

        // Valid client preface followed by a PING frame (rather than the required SETTINGS frame) that is larger than
        // the maximum frame size
        int maxFrameSize = ConnectionSettingsBase.DEFAULT_MAX_FRAME_SIZE;
        int payloadSize = maxFrameSize + 1;
        // The complete payload is never sent
        byte[] frame = new byte[9 + (sendPayload ? maxFrameSize : 0)];
        // Header
        // Length
        ByteUtil.setThreeBytes(frame, 0, payloadSize);
        // Type
        frame[3] = FrameType.PING.getIdByte();
        // No flags
        // Stream 0
        // Payload (if any) is all zeros

        try {
            os.write(Http2Parser.CLIENT_PREFACE_START);
            os.write(frame);
            os.flush();
        } catch (SocketException se) {
            // The server may close the connection before the client has finished writing the payload
            if (!sendPayload) {
                throw se;
            }
        }

        try {
            parser.readFrame();
        } catch (SocketTimeoutException ste) {
            Assert.fail("The server did not close the connection after receiving an oversized frame instead of the " +
                    "initial SETTINGS frame");
        } catch (IOException ioe) {
            /*
             * The connection was closed without the client reading a GOAWAY frame. This is expected without async IO
             * (an invalid connection preface closes the connection without a GOAWAY frame) and when the server closed
             * the connection with some of the sent payload unread (the connection may be reset). With async IO and
             * without a payload, on some platform / Connector combinations (e.g. Windows / NIO2), the TCP connection
             * close may be processed before the client gets a chance to read the GOAWAY frame.
             */
            if (useAsyncIO && !sendPayload) {
                Connector connector = getTomcatInstance().getConnector();
                if (!(ioe instanceof SocketException && JrePlatform.IS_WINDOWS &&
                        connector.getProtocolHandlerClassName().contains("Nio2"))) {
                    throw ioe;
                }
            }
            return;
        }

        // The GOAWAY frame must report the frame size error
        String trace = output.getTrace();
        Assert.assertTrue(trace, trace.startsWith("0-Goaway-[1]-["));
        Assert.assertTrue(trace, trace.endsWith("]-[" + sm.getString("http2Parser.payloadTooBig",
                Integer.toString(payloadSize), Integer.toString(maxFrameSize)) + "]"));
    }
}
