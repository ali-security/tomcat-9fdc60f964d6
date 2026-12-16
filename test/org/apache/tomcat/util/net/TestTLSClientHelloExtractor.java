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
package org.apache.tomcat.util.net;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.TLSClientHelloExtractor.ExtractorResult;

public class TestTLSClientHelloExtractor {

    @Test
    public void testInputNeedRead01() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);
        doTestInputNeedRead(testInput);
    }


    @Test(expected=IOException.class)
    public void testInputMalformed01() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);

        // TLS handshake
        testInput.put((byte) 22);
        // TLS 1.0
        testInput.put((byte) 3);
        testInput.put((byte) 1);
        // Record length 0 (correct, but not legal)
        testInput.put((byte) 0);
        testInput.put((byte) 0);

        doTestInputNeedRead(testInput);
    }


    @Test(expected=IOException.class)
    public void testInputMalformed02() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);

        // TLS handshake
        testInput.put((byte) 22);
        // TLS 1.0
        testInput.put((byte) 3);
        testInput.put((byte) 1);
        // Record length 4
        testInput.put((byte) 0);
        testInput.put((byte) 4);
        // Type 1 (client hello)
        testInput.put((byte) 1);
        // Client hello size 0 (correct, but not legal)
        testInput.put((byte) 0);
        testInput.put((byte) 0);
        testInput.put((byte) 0);

        doTestInputNeedRead(testInput);
    }


    public void doTestInputMalformed(ByteBuffer input) throws IOException {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(input);
        // Expect this to fail
        extractor.getResult();
    }


    public void doTestInputNeedRead(ByteBuffer input) throws IOException {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(input);
        // Expect this to fail
        ExtractorResult result = extractor.getResult();
        Assert.assertEquals(ExtractorResult.NEED_READ, result);
    }


    @Test
    public void testSniValue() throws IOException {
        ByteBuffer testInput = createClientHelloWithSni("FooBar.example.com");

        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(testInput);

        Assert.assertEquals(ExtractorResult.COMPLETE, extractor.getResult());
        Assert.assertEquals("foobar.example.com", extractor.getSNIValue());
    }


    /*
     * RFC 6066 does not permit a trailing period in the SNI host name. Such a
     * host name would not match any SSLHostConfig and would therefore select
     * the default configuration so it must be rejected.
     */
    @Test(expected=IOException.class)
    public void testSniValueTrailingPeriod() throws IOException {
        ByteBuffer testInput = createClientHelloWithSni("foobar.example.com.");

        new TLSClientHelloExtractor(testInput);
    }


    private static ByteBuffer createClientHelloWithSni(String sni) {
        byte[] sniBytes = sni.getBytes(StandardCharsets.UTF_8);

        // Server name list length (2) + name type (1) + name length (2) + name
        int sniExtensionDataLength = 2 + 1 + 2 + sniBytes.length;
        // Extension type (2) + extension data length (2) + extension data
        int extensionsLength = 2 + 2 + sniExtensionDataLength;
        // Version (2) + random (32) + session ID length (1) + cipher suites
        // length (2) + one cipher suite (2) + compression methods length (1) +
        // one compression method (1) + extensions length (2) + extensions
        int clientHelloLength = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extensionsLength;
        // Handshake type (1) + client hello length (3) + client hello
        int recordLength = 1 + 3 + clientHelloLength;

        ByteBuffer testInput = ByteBuffer.allocate(5 + recordLength);

        // TLS handshake
        testInput.put((byte) 22);
        // TLS 1.0
        testInput.put((byte) 3);
        testInput.put((byte) 1);
        // Record length
        testInput.putShort((short) recordLength);
        // Type 1 (client hello)
        testInput.put((byte) 1);
        // Client hello length (3 bytes)
        testInput.put((byte) 0);
        testInput.putShort((short) clientHelloLength);
        // TLS 1.2
        testInput.put((byte) 3);
        testInput.put((byte) 3);
        // Random
        testInput.put(new byte[32]);
        // Empty session ID
        testInput.put((byte) 0);
        // One cipher suite - TLS_RSA_WITH_AES_128_CBC_SHA
        testInput.putShort((short) 2);
        testInput.putShort((short) 0x002F);
        // One compression method - null
        testInput.put((byte) 1);
        testInput.put((byte) 0);
        // Extensions
        testInput.putShort((short) extensionsLength);
        // Server name extension
        testInput.putShort((short) 0);
        testInput.putShort((short) sniExtensionDataLength);
        // Server name list
        testInput.putShort((short) (1 + 2 + sniBytes.length));
        // Host name
        testInput.put((byte) 0);
        testInput.putShort((short) sniBytes.length);
        testInput.put(sniBytes);

        return testInput;
    }
}
