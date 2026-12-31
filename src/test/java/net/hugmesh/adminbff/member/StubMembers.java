package net.hugmesh.adminbff.member;

import org.springframework.web.reactive.function.client.WebClient;

/** The real service on a stand-in for the sign-in service, for tests of other packages. */
public final class StubMembers {
    private StubMembers() { }

    public static MemberCreateService on(WebClient casdoor) {
        return new MemberCreateService(casdoor, "org", "app", null);
    }
}
