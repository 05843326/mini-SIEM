package pl.mateusz.projektinzynierski.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {

  @Bean
  SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.csrf(csrf -> csrf.disable())
        .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .authorizeHttpRequests(
            auth ->
                auth.requestMatchers("/error")
                    .permitAll()
                    .requestMatchers(HttpMethod.POST, "/api/events")
                    .hasAnyRole("COLLECTOR", "ADMIN")
                    .requestMatchers(HttpMethod.GET, "/api/alerts", "/api/alerts/**")
                    .hasAnyRole("ANALYST", "ADMIN")
                    .requestMatchers(HttpMethod.PATCH, "/api/alerts/**")
                    .hasAnyRole("ANALYST", "ADMIN")
                    .requestMatchers(HttpMethod.DELETE, "/api/alerts/**")
                    .hasRole("ADMIN")
                    .requestMatchers("/api/generator/**", "/api/replay/**", "/api/benchmark/**")
                    .hasRole("ADMIN")
                    .anyRequest()
                    .denyAll())
        .httpBasic(Customizer.withDefaults());
    return http.build();
  }

  @Bean
  PasswordEncoder passwordEncoder() {
    return PasswordEncoderFactories.createDelegatingPasswordEncoder();
  }

  @Bean
  UserDetailsService users(
      PasswordEncoder encoder,
      @Value("${siem.security.admin-password}") String adminPassword,
      @Value("${siem.security.analyst-password}") String analystPassword,
      @Value("${siem.security.collector-password}") String collectorPassword) {
    return new InMemoryUserDetailsManager(
        User.withUsername("admin").password(encoder.encode(adminPassword)).roles("ADMIN").build(),
        User.withUsername("analyst")
            .password(encoder.encode(analystPassword))
            .roles("ANALYST")
            .build(),
        User.withUsername("collector")
            .password(encoder.encode(collectorPassword))
            .roles("COLLECTOR")
            .build());
  }
}
