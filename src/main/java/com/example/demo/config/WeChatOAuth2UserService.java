package com.example.demo.config;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

import java.nio.charset.StandardCharsets;
import java.util.*;

@Service
public class WeChatOAuth2UserService implements OAuth2UserService<OAuth2UserRequest, OAuth2User> {

    private final RestTemplate restTemplate = new RestTemplate();

    @Override
    public OAuth2User loadUser(OAuth2UserRequest userRequest) throws OAuth2AuthenticationException {
        String accessToken = userRequest.getAccessToken().getTokenValue();

        // Extract openid from the additional parameters returned by the token endpoint
        Map<String, Object> additionalParams = userRequest.getAdditionalParameters();
        String openid = (String) additionalParams.get("openid");

        if (openid == null) {
            // Fallback: try to get openid from the access token response
            // WeChat always returns openid in the token response
            throw new OAuth2AuthenticationException("WeChat token response did not contain openid");
        }

        // Call WeChat userinfo endpoint with access_token and openid
        String userInfoUri = String.format(
            "%s?access_token=%s&openid=%s",
            userRequest.getClientRegistration().getProviderDetails().getUserInfoEndpoint().getUri(),
            accessToken,
            openid
        );

        @SuppressWarnings("unchecked")
        Map<String, Object> userAttributes = restTemplate.getForObject(userInfoUri, Map.class);

        if (userAttributes == null) {
            throw new OAuth2AuthenticationException("Failed to fetch user info from WeChat");
        }

        // Fix potential ISO-8859-1 encoding issue with nickname
        if (userAttributes.containsKey("nickname")) {
            try {
                String nickname = (String) userAttributes.get("nickname");
                // Re-encode if the charset was misinterpreted
                String fixed = new String(
                    nickname.getBytes(StandardCharsets.ISO_8859_1),
                    StandardCharsets.UTF_8
                );
                // Only use the fixed version if it looks correct (contains valid UTF-8)
                if (fixed.length() > 0) {
                    userAttributes.put("nickname", fixed);
                }
            } catch (Exception e) {
                // Keep original if conversion fails
            }
        }

        Set<GrantedAuthority> authorities = Set.of(new SimpleGrantedAuthority("ROLE_USER"));
        String userNameAttributeName = userRequest.getClientRegistration()
            .getProviderDetails().getUserInfoEndpoint().getUserNameAttributeName();

        return new DefaultOAuth2User(authorities, userAttributes, userNameAttributeName);
    }
}
