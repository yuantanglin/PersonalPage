package com.example.demo.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    private final WeChatOAuth2UserService weChatOAuth2UserService;
    private final WeChatAccessTokenResponseClient weChatAccessTokenResponseClient;

    public SecurityConfig(WeChatOAuth2UserService weChatOAuth2UserService,
                          WeChatAccessTokenResponseClient weChatAccessTokenResponseClient) {
        this.weChatOAuth2UserService = weChatOAuth2UserService;
        this.weChatAccessTokenResponseClient = weChatAccessTokenResponseClient;
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http,
                                                    ClientRegistrationRepository clientRegistrationRepository)
            throws Exception {

        // Custom authorization request resolver to handle #wechat_redirect
        WeChatAuthorizationRequestResolver resolver =
                new WeChatAuthorizationRequestResolver(clientRegistrationRepository, "/oauth2/authorization");

        http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/login", "/css/**", "/js/**", "/images/**").permitAll()
                .requestMatchers("/oauth2/**").permitAll()
                .requestMatchers("/login/oauth2/**").permitAll()
                .anyRequest().authenticated()
            )
            .oauth2Login(oauth2 -> oauth2
                .loginPage("/login")
                .authorizationEndpoint(authorization -> authorization
                    .authorizationRequestResolver(resolver)
                )
                .tokenEndpoint(token -> token
                    .accessTokenResponseClient(weChatAccessTokenResponseClient)
                )
                .userInfoEndpoint(userInfo -> userInfo
                    .userService(weChatOAuth2UserService)
                )
                .defaultSuccessUrl("/dashboard", true)
            )
            .logout(logout -> logout
                .logoutSuccessUrl("/login?logout")
                .invalidateHttpSession(true)
                .deleteCookies("JSESSIONID")
            );

        return http.build();
    }
}
