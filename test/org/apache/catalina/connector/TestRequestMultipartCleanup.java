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
package org.apache.catalina.connector;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;

import javax.servlet.MultipartConfigElement;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;

/*
 * When the processing of a multi-part upload fails, the temporary copies of
 * the uploaded parts written to the upload location must be deleted
 * immediately rather than left for GC to clean up. See CVE-2025-61795.
 */
public class TestRequestMultipartCleanup extends TomcatBaseTest {

    private static final String BOUNDARY = "----TomcatMultipartCleanupBoundary";

    private static final String ACCEPTED = "ACCEPTED";
    private static final String REJECTED = "REJECTED";

    private static final int PART_SIZE = 1024;


    /*
     * The parts are parsed (and written to disk) successfully but processing
     * then fails as the non-file part exceeds maxPostSize. All the temporary
     * files must be removed as soon as the failure is detected.
     */
    @Test
    public void testTempFilesRemovedOnFailure() throws Exception {
        File location = startTomcat(PART_SIZE / 2);

        String result = doRequest();

        // No temporary files left while the request is still being processed
        Assert.assertEquals(REJECTED + "-0", result);
        // ... nor once it has completed
        Assert.assertEquals(0, countFiles(location));
    }


    /*
     * Control: the same upload is accepted when within limits and, while the
     * request is being processed, the temporary files are present.
     */
    @Test
    public void testTempFilesPresentOnSuccess() throws Exception {
        startTomcat(-1);

        String result = doRequest();

        Assert.assertEquals(ACCEPTED + "-3", result);
    }


    private File startTomcat(int maxPostSize) throws Exception {
        Tomcat tomcat = getTomcatInstance();

        if (maxPostSize >= 0) {
            tomcat.getConnector().setMaxPostSize(maxPostSize);
        }

        File location = Files.createTempDirectory(getTemporaryDirectory().toPath(), "multipart").toFile();
        addDeleteOnTearDown(location);

        Context ctx = tomcat.addContext("", TEMP_DIR);
        Wrapper w = Tomcat.addServlet(ctx, "upload", new CleanupServlet(location));
        // fileSizeThreshold of zero so every part is written to disk
        w.setMultipartConfigElement(new MultipartConfigElement(location.getAbsolutePath(), -1, -1, 0));
        ctx.addServletMappingDecoded("/upload", "upload");

        tomcat.start();

        return location;
    }


    private String doRequest() throws IOException {
        char[] content = new char[PART_SIZE];
        Arrays.fill(content, 'a');
        String value = new String(content);

        byte[] body = ("--" + BOUNDARY + "\r\n" +
                "Content-Disposition: form-data; name=\"file1\"; filename=\"file1.txt\"\r\n" +
                "Content-Type: text/plain\r\n" +
                "\r\n" +
                value + "\r\n" +
                "--" + BOUNDARY + "\r\n" +
                "Content-Disposition: form-data; name=\"data\"\r\n" +
                "\r\n" +
                value + "\r\n" +
                "--" + BOUNDARY + "\r\n" +
                "Content-Disposition: form-data; name=\"file2\"; filename=\"file2.txt\"\r\n" +
                "Content-Type: text/plain\r\n" +
                "\r\n" +
                value + "\r\n" +
                "--" + BOUNDARY + "--\r\n").getBytes(StandardCharsets.ISO_8859_1);

        URL url = new URL("http://localhost:" + getPort() + "/upload");
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setRequestMethod("POST");
        conn.setDoOutput(true);
        conn.setDoInput(true);
        conn.setUseCaches(false);
        conn.setRequestProperty("Content-Type", "multipart/form-data; boundary=" + BOUNDARY);
        conn.setFixedLengthStreamingMode(body.length);

        try (OutputStream os = conn.getOutputStream()) {
            os.write(body);
        }

        int rc = conn.getResponseCode();
        Assert.assertEquals(HttpServletResponse.SC_OK, rc);

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (InputStream is = conn.getInputStream()) {
            byte[] buf = new byte[8192];
            int read;
            while ((read = is.read(buf)) > 0) {
                baos.write(buf, 0, read);
            }
        } finally {
            conn.disconnect();
        }
        return new String(baos.toByteArray(), StandardCharsets.UTF_8).trim();
    }


    private static int countFiles(File location) {
        String[] files = location.list();
        if (files == null) {
            return 0;
        }
        return files.length;
    }


    private static class CleanupServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        private final File location;

        CleanupServlet(File location) {
            this.location = location;
        }

        @Override
        protected void doPost(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            resp.setContentType("text/plain");
            resp.setCharacterEncoding("UTF-8");
            PrintWriter pw = resp.getWriter();
            try {
                req.getParts();
            } catch (IllegalStateException ise) {
                pw.print(REJECTED + "-" + countFiles(location));
                return;
            }
            pw.print(ACCEPTED + "-" + countFiles(location));
        }
    }
}
