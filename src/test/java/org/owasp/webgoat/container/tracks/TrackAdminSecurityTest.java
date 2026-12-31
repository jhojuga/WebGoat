/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.tracks;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.setup.MockMvcBuilders.webAppContextSetup;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.WebGoat;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.test.context.support.WithAnonymousUser;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.context.WebApplicationContext;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, classes = WebGoat.class)
@TestPropertySource(
    locations = {
      "classpath:/application-webgoat.properties",
      "classpath:/application-webgoat-test.properties"
    })
class TrackAdminSecurityTest {

  private MockMvc mockMvc;
  @Autowired private WebApplicationContext wac;

  private static final String EXPORT_ENDPOINT = "/service/admin/tracks/export";
  private static final String VALID_EXPORT_BODY =
      """
      {
        "title":"Workshop",
        "description":"Path for class",
        "lessons":["SqlInjection","CrossSiteScripting"]
      }
      """;

  @BeforeEach
  void setup() {
    mockMvc = webAppContextSetup(wac).apply(springSecurity()).build();
  }

  @Test
  @WithAnonymousUser
  void exportRequiresAuthentication() throws Exception {
    mockMvc
        .perform(
            post(EXPORT_ENDPOINT)
                .header("x-requested-with", "XMLHttpRequest")
                .contentType(MediaType.APPLICATION_JSON)
                .content(VALID_EXPORT_BODY))
        .andExpect(status().isUnauthorized());
  }

  @Test
  @WithMockUser(username = "student", authorities = "WEBGOAT_USER")
  void exportRequiresAdminAuthority() throws Exception {
    mockMvc
        .perform(post(EXPORT_ENDPOINT).contentType(MediaType.APPLICATION_JSON).content(VALID_EXPORT_BODY))
        .andExpect(status().isForbidden());
  }

  @Test
  @WithMockUser(username = "adminuser", authorities = "WEBGOAT_ADMIN")
  void exportRejectsInvalidInput() throws Exception {
    mockMvc
        .perform(
            post(EXPORT_ENDPOINT)
                .contentType(MediaType.APPLICATION_JSON)
                .content(
                    """
                    {
                      "title":"Workshop",
                      "description":"Path for class",
                      "lessons":["SqlInjection","NotExistingLesson"]
                    }
                    """))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("unknown.lessons"));
  }

  @Test
  @WithMockUser(username = "adminuser", authorities = "WEBGOAT_ADMIN")
  void exportHandlesTrackValidationErrorsWithoutServerError() throws Exception {
    mockMvc
        .perform(
            post(EXPORT_ENDPOINT)
                .contentType(MediaType.APPLICATION_JSON)
                .content(
                    """
                    {
                      "title":" ",
                      "description":"Path for class",
                      "lessons":["SqlInjection"]
                    }
                    """))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("title"));
  }
}