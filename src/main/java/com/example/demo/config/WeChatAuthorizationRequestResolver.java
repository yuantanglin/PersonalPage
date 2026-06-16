package com.example.demo.config;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.crypto.keygen.Base64StringKeyGenerator;
import org.springframework.security.crypto.keygen.StringKeyGenerator;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;

/**
 * Custom resolver that appends the mandatory <code>#wechat_redirect</code> fragment
 * to WeChat's authorization URI. Spring Security's default URI builder rejects
 * fragments, so we override the redirect URI after the request is built.
 */
public class WeChatAuthorizationRequestResolver implements OAuth2AuthorizationRequestResolver {

    private final DefaultOAuth2AuthorizationRequestResolver defaultResolver;
    private final StringKeyGenerator stateGenerator = new Base64StringKeyGenerator();

    public WeChatAuthorizationRequestResolver(
            ClientRegistrationRepository clientRegistrationRepository,
            String authorizationRequestBaseUri) {
        this.defaultResolver = new DefaultOAuth2AuthorizationRequestResolver(
                clientRegistrationRepository, authorizationRequestBaseUri);
    }

    @Override
    public OAuth2AuthorizationRequest resolve(HttpServletRequest request) {
        OAuth2AuthorizationRequest req = defaultResolver.resolve(request);
        return customizeRequest(req);
    }

    @Override
    public OAuth2AuthorizationRequest resolve(
            HttpServletRequest request, String clientRegistrationId) {
        OAuth2AuthorizationRequest req = defaultResolver.resolve(request, clientRegistrationId);
        return customizeRequest(req);
    }

    private OAuth2AuthorizationRequest customizeRequest(OAuth2AuthorizationRequest request) {
        if (request == null) {
            return null;
        }

        String registrationId = (String) request.getAttributes().get("registration_id");
        if (!"wechat".equals(registrationId)) {
            return request;
        }

        // WeChat specific: append #wechat_redirect to authorization URI
        // and add appid parameter explicitly
        String originalUri = request.getAuthorizationUri();
        String wechatUri = originalUri + "#wechat_redirect";

        // Store the original attributes
        HashMap<String, Object> attrs = new LinkedHashMap<>(request.getAttributes());

        return OAuth2AuthorizationRequest.from(request)
                .authorizationUri(wechatUri)
                .attributes(attrs)
                .build();
    }
}
