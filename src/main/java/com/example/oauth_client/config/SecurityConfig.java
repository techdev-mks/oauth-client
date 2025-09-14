package com.example.oauth_client.config;

import javax.sql.DataSource;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.jdbc.DataSourceBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.oauth2.client.JdbcOAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.ClientRegistrations;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.AuthenticatedPrincipalOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Autowired
    private CustomAuthFailureHandler customAuthFailureHandler;

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
            .authorizeHttpRequests(authorize -> authorize
                .requestMatchers("/", "/public", "/login-error").permitAll() // Allow access to home, public, and error pages
                .requestMatchers("/h2-client-console/**").permitAll()
                .anyRequest().authenticated() // All other requests require authentication
            )
            .oauth2Login(oauth2Login -> oauth2Login
                // Redirect to our custom Authorization Server's login (if not already logged in)
                .loginPage("/oauth2/authorization/my-oauth-client")
                .failureHandler(customAuthFailureHandler)
                .defaultSuccessUrl("/secured", true) // Redirect to /secured after successful login
                .failureUrl("/login-error") // Redirect to /login-error on failed login
            )
            .logout(logout -> logout
                .logoutSuccessUrl("/") // Redirect to home page after logout
                .permitAll() // Allow everyone to access the logout endpoint
            )// CRITICAL: Disable CSRF for H2 console paths
            .csrf(csrf -> csrf
                .ignoringRequestMatchers("/h2-client-console/**") // Disable CSRF for H2 console paths
            )
            // CRITICAL: Disable X-Frame-Options for H2 console
            .headers(headers -> headers
                .frameOptions(Customizer.withDefaults()).disable() // Use sameOrigin by default, or disable for debugging
            );
        return http.build();
    }

     // NEW: Explicitly define the DataSource bean for the client service
    // @Bean
    // public DataSource clientDataSource() {
    //     // Spring Boot's DataSourceBuilder will pick up properties from application.properties
    //     return DataSourceBuilder.create().build();
    // }

    // NEW: Explicitly define the JdbcTemplate bean for the client service
    @Bean
    public JdbcTemplate clientJdbcTemplate(DataSource clientDataSource) {
        return new JdbcTemplate(clientDataSource);
    }

    // This now directly defines the "my-oauth-client" and its requested scopes.
    @Bean
    public ClientRegistrationRepository clientRegistrationRepository() {
        ClientRegistration clientRegistration = ClientRegistrations.fromOidcIssuerLocation("http://localhost:9000")
                .registrationId("my-oauth-client")
                .clientId("my-oauth-client")
                .clientSecret("secret")
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("http://localhost:8080/login/oauth2/code/my-oauth-client")
                .clientName("My OAuth Client Demo")
                .authorizationUri("http://localhost:9000/oauth2/authorize")
                .tokenUri("http://localhost:9000/oauth2/token")
                .jwkSetUri("http://localhost:9000/oauth2/jwks")
                .userInfoUri("http://localhost:9000/userinfo")
                .userNameAttributeName("sub")
                // Define ALL scopes your client intends to request here in code
                .scope(OidcScopes.OPENID, OidcScopes.PROFILE, "message.read", "message.write", "student.read", "student.write", "admin")
                .build();

        return new InMemoryClientRegistrationRepository(clientRegistration);
    }

    // NEW: Configure JdbcOAuth2AuthorizedClientService for token persistence
    @Bean
    public JdbcOAuth2AuthorizedClientService authorizedClientService(
            JdbcTemplate clientJdbcTemplate, ClientRegistrationRepository clientRegistrationRepository) {
        return new JdbcOAuth2AuthorizedClientService(clientJdbcTemplate, clientRegistrationRepository);
    }

    // This bean is still needed for @RegisteredOAuth2AuthorizedClient annotation and WebClient integration
    @Bean
    public OAuth2AuthorizedClientRepository authorizedClientRepository(
            JdbcOAuth2AuthorizedClientService authorizedClientService) {
        return new AuthenticatedPrincipalOAuth2AuthorizedClientRepository(authorizedClientService);
    }

    // This bean is also needed for automatic token refresh and obtaining new tokens if @RegisteredOAuth2AuthorizedClient is not enough.
    @Bean
    public OAuth2AuthorizedClientManager authorizedClientManager(
            ClientRegistrationRepository clientRegistrationRepository,
            OAuth2AuthorizedClientRepository authorizedClientRepository) {

        OAuth2AuthorizedClientProvider authorizedClientProvider =
                OAuth2AuthorizedClientProviderBuilder.builder()
                        .authorizationCode()
                        .refreshToken()
                        .clientCredentials()
                        .build();

        DefaultOAuth2AuthorizedClientManager authorizedClientManager =
                new DefaultOAuth2AuthorizedClientManager(
                        clientRegistrationRepository, authorizedClientRepository);
        authorizedClientManager.setAuthorizedClientProvider(authorizedClientProvider);

        return authorizedClientManager;
    }
}
