package net.hugmesh.adminbff.contentedit;

import org.junit.jupiter.api.Test;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;

import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** Every route of the content editors is SUPERADMIN only; a new one cannot be added unguarded. */
class ContentEditControllerSecurityTest {

    private static boolean isRoute(Method m) {
        return m.isAnnotationPresent(GetMapping.class) || m.isAnnotationPresent(PutMapping.class)
                || m.isAnnotationPresent(PostMapping.class) || m.isAnnotationPresent(DeleteMapping.class)
                || m.isAnnotationPresent(PatchMapping.class);
    }

    @Test
    void everyRouteRequiresSuperadmin() {
        List<Method> routes = Arrays.stream(ContentEditController.class.getDeclaredMethods())
                .filter(ContentEditControllerSecurityTest::isRoute).toList();
        // pages, shell options and app attributes, each get and put, the token check, the proposed
        // changes list, and disconnect and reconnect (#1609)
        assertThat(routes).hasSize(10);
        for (Method m : routes) {
            PreAuthorize pa = m.getAnnotation(PreAuthorize.class);
            assertThat(pa).as(m.getName() + " must be guarded").isNotNull();
            assertThat(pa.value()).as(m.getName()).isEqualTo("hasRole('SUPERADMIN')");
        }
    }
}
