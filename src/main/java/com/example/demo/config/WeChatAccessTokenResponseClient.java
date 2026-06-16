package com.example.demo.config;

import org.springframework.http.*;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.UriComponentsBuilder;

import java.util.Map;
import java.util.Set;

@Component
public class WeChatAccessTokenResponseClient
        implements OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> {

    private final RestTemplate restTemplate = new RestTemplate();

    @Override
    public OAuth2AccessTokenResponse getTokenResponse(
            OAuth2AuthorizationCodeGrantRequest authorizationGrantRequest) throws OAuth2AuthenticationException {

        ClientRegistration registration = authorizationGrantRequest.getClientRegistration();
        String code = authorizationGrantRequest.getAuthorizationExchange()
            .getAuthorizationResponse().getCode();

        // WeChat uses GET with query parameters instead of POST with form body
        String tokenUri = UriComponentsBuilder
            .fromUriString(registration.getProviderDetails().getTokenUri())
            .queryParam("appid", registration.getClientId())
            .queryParam("secret", registration.getClientSecret())
            .queryParam("code", code)
            .queryParam("grant_type", "authorization_code")
            .build()
            .toUriString();

        @SuppressWarnings("unchecked")
        Map<String, Object> tokenResponse = restTemplate.getForObject(tokenUri, Map.class);

        if (tokenResponse == null || tokenResponse.containsKey("errcode")) {
            throw new OAuth2AuthenticationException(
                "Failed to get access token from WeChat: " + tokenResponse);
        }

        // WeChat token response: access_token, expires_in, refresh_token, openid, scope, unionid
        String accessToken = (String) tokenResponse.get("access_token");
        String refreshToken = (String) tokenResponse.get("refresh_token");
        Integer expiresIn = tokenResponse.get("expires_in") instanceof Integer
            ? (Integer) tokenResponse.get("expires_in")
            : Integer.parseInt(tokenResponse.get("expires_in").toString());
        String scope = (String) tokenResponse.get("scope");
        String openid = (String) tokenResponse.get("openid");

        // Pass openid and unionid as additional parameters so the user service can use them
        Map<String, Object> additionalParams = new java.util.HashMap<>();
        additionalParams.put("openid", openid);
        if (tokenResponse.containsKey("unionid")) {
            additionalParams.put("unionid", tokenResponse.get("unionid"));
        }

        return OAuth2AccessTokenResponse
            .withToken(accessToken)
            .tokenType(OAuth2AccessToken.TokenType.BEARER)
            .expiresIn(expiresIn)
            .refreshToken(refreshToken)
            .scopes(Set.of(scope != null ? scope.split(",") : new String[]{"snsapi_login"}))
            .additionalParameters(additionalParams)
            .build();
    }
}
