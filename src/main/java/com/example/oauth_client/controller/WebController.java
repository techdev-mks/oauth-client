package com.example.oauth_client.controller;

import java.net.URI;
import java.security.Principal;

import org.json.JSONObject;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.annotation.RegisteredOAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;

import reactor.core.publisher.Mono;

@Controller
public class WebController {

    // Inject URLs for resource servers from application.properties
    @Value("${resource.server.auth-server.messages.url}")
    private String authServerMessagesUrl;

    @Value("${resource.server.student-service.base.url}")
    private String studentServiceBaseUrl;

    private final WebClient webClient;
    private final ClientRegistrationRepository clientRegistrationRepository; // New injection
    private final OAuth2AuthorizedClientService authorizedClientService; // New injection


    public WebController(WebClient.Builder webClientBuilder, ClientRegistrationRepository clientRegistrationRepository,
                           OAuth2AuthorizedClientService authorizedClientService) {
        this.webClient = webClientBuilder.build();
        this.clientRegistrationRepository = clientRegistrationRepository;
        this.authorizedClientService = authorizedClientService;
    }

    @GetMapping("/")
    public String home() {
        return "home"; // Renders src/main/resources/templates/home.html
    }

    @GetMapping("/logout")
    public Mono<String> logout(Principal principal) {
        System.out.println("===============1----");
        if (principal instanceof OAuth2AuthenticationToken oauth2Authentication) {
            // Get the principal, which is an OAuth2User (or more specifically, an OidcUser if 'openid' scope used)
            OAuth2User oAuth2User = (OAuth2User) oauth2Authentication.getPrincipal();

            OidcIdToken idToken;
            // CHECK IF THE PRINCIPAL IS AN OIDCUSER BEFORE TRYING TO GET ID TOKEN
            if (oAuth2User instanceof OidcUser oidcUser) {
                idToken = oidcUser.getIdToken();
            } else {
                System.out.println("===============2----");
                System.err.println("Authenticated principal is not an OidcUser. Cannot perform OIDC logout.");
                return Mono.just("logout"); // Fallback if not OIDC flow
            }

            if (idToken == null) {
                System.out.println("===============3----");
                System.err.println("ID Token is null even for OidcUser. Cannot perform OIDC logout. Falling back to local logout.");
                return Mono.just("logout");
            }

            ClientRegistration clientRegistration = clientRegistrationRepository.findByRegistrationId(
                    oauth2Authentication.getAuthorizedClientRegistrationId());

            if (clientRegistration == null) {
                System.out.println("===============4----");
                System.err.println("ClientRegistration not found for ID: " + oauth2Authentication.getAuthorizedClientRegistrationId());
                return Mono.just("logout.html"); // Fallback
            }

            // Fetch the Authorization Server's OIDC provider configuration
            return webClient.get()
                    .uri(clientRegistration.getProviderDetails().getIssuerUri() + "/.well-known/openid-configuration")
                    .retrieve()
                    .bodyToMono(String.class)
                    .flatMap(oidcConfigJson -> {
                        try {
                            JSONObject jsonObject = new JSONObject(oidcConfigJson);
                            String endSessionEndpoint = jsonObject.getString("end_session_endpoint");

                            String postLogoutRedirectUri = URI.create("http://localhost:8080/logout.html").toASCIIString();

                            String logoutUrl = endSessionEndpoint +
                                    "?id_token_hint=" + idToken.getTokenValue() +
                                    "&post_logout_redirect_uri=" + postLogoutRedirectUri;

                            System.out.println("Redirecting to Auth Server for OIDC logout: " + logoutUrl);
                            System.out.println("===============5----");
                            return Mono.just("redirect:" + logoutUrl);
                        } catch (Exception e) {
                            System.out.println("===============6----");
                            System.err.println("Error parsing OIDC config or constructing logout URL: " + e.getMessage());
                            return Mono.just("redirect:/logout.html"); // Fallback
                        }
                    })
                    .onErrorResume(e -> {
                        System.out.println("===============7----");
                        System.err.println("Error fetching OIDC config for logout: " + e.getMessage());
                        return Mono.just("logout.html"); // Catch errors during OIDC config fetch
                    });

        }
        System.out.println("===============8----");
        System.out.println("Principal is not OAuth2AuthenticationToken. Performing local logout.");
        return Mono.just("logout.html");
    }

    @GetMapping("/public")
    public String publicPage() {
        return "public"; // Renders src/main/resources/templates/public.html
    }

    @GetMapping("/secured")
    public String securedPage(@AuthenticationPrincipal OAuth2User oauth2User, Model model) {
        if (oauth2User != null) {
            model.addAttribute("userName", oauth2User.getName());
            model.addAttribute("userAttributes", oauth2User.getAttributes());
        }
        return "secured"; // Renders src/main/resources/templates/secured.html
    }

    @GetMapping("/login-error")
    public String loginError() {
        return "login-error"; // Renders src/main/resources/templates/login-error.html
    }

    // Endpoint to call a protected resource on the Authorization Server (messages endpoint)
    @GetMapping("/fetch-auth-server-messages")
    public Mono<String> fetchAuthServerMessages(
            @RegisteredOAuth2AuthorizedClient("my-oauth-client") OAuth2AuthorizedClient authorizedClient,
            Model model) {

        // Use the access token to call the protected resource on Auth Server
        return webClient.get()
                .uri(authServerMessagesUrl)
                .headers(headers -> headers.setBearerAuth(authorizedClient.getAccessToken().getTokenValue()))
                .retrieve()
                .bodyToMono(String.class) // Assuming it returns a String message
                .map(message -> {
                    model.addAttribute("resourceMessage", "Message from Auth Server: " + message);
                    return "resource-response"; // Renders a new HTML page to show the response
                })
                .onErrorResume(e -> {
                    model.addAttribute("resourceMessage", "Error fetching messages from Auth Server: " + e.getMessage());
                    return Mono.just("resource-response");
                });
    }

    // Endpoint to call a protected resource on the Student Service (students list)
    @GetMapping("/fetch-students")
    public Mono<String> fetchStudents(
            @RegisteredOAuth2AuthorizedClient("my-oauth-client") OAuth2AuthorizedClient authorizedClient,
            Model model) {

        System.out.println("===================fetch student==========");
        // This call requires 'student.read' scope
        return webClient.get()
                .uri(studentServiceBaseUrl)
                .headers(headers -> headers.setBearerAuth(authorizedClient.getAccessToken().getTokenValue()))
                .retrieve()
                .bodyToMono(String.class) // Assuming it returns JSON string for simplicity
                .map(studentListJson -> {
                    model.addAttribute("resourceMessage", "Students List from Student Service: " + studentListJson);
                    return "resource-response"; // Re-use existing template or create a new one
                })
                .onErrorResume(WebClientResponseException.class, e -> {
                    //e.printStackTrace();
                    System.out.println(e.getMessage());
                    System.out.println(e.getResponseBodyAsString());
                    //model.addAttribute("resourceMessage", "Error fetching students from Student Service: " + e.getMessage());
                    model.addAttribute("resourceMessage", e.getResponseBodyAsString());
                    return Mono.just("resource-response");
                });
    }
}