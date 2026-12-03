package net.hugmesh.adminbff.memberdefaults;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class MemberDefaultRolesSeederTest {

    @Test
    void parseSplitsOnCommasAndSpaces() {
        assertEquals(List.of("forum", "matrix", "mastodon"), MemberDefaultRolesSeeder.parse("forum, matrix  mastodon"));
    }

    @Test
    void parseOfBlankOrNullIsEmptyMeaningOff() {
        assertEquals(List.of(), MemberDefaultRolesSeeder.parse(null));
        assertEquals(List.of(), MemberDefaultRolesSeeder.parse("  "));
        assertEquals(List.of(), MemberDefaultRolesSeeder.parse(","));
    }
}
