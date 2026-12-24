package net.hugmesh.adminbff.homeaccess;

import java.util.regex.Pattern;

import net.hugmesh.commons.web.ApiException;

/**
 * A Casdoor group of home and building management (generator docs/HOME-BUILDING.md):
 * {@code home--<building>--<room>} opens one room, {@code home--<building>} every room of a
 * building. The slugs are lower-case letters, digits and single hyphens, so {@code --} only ever
 * separates the parts and no slug can name another building's group.
 *
 * @param building the building's slug
 * @param room     the room's slug, or null for the whole building
 */
record HomeGroup(String building, String room) {

    /** What a building or room slug looks like. */
    static final String SLUG = "[a-z0-9]+(?:-[a-z0-9]+)*";

    private static final int MAX_SLUG = 40;
    private static final Pattern SLUG_PATTERN = Pattern.compile(SLUG);

    HomeGroup {
        requireSlug(building, "building");
        if (room != null) {
            requireSlug(room, "room");
        }
    }

    static HomeGroup building(String building) {
        return new HomeGroup(building, null);
    }

    boolean wholeBuilding() {
        return room == null;
    }

    /** The Casdoor group name, without its organization. */
    String groupName() {
        return wholeBuilding() ? "home--" + building : "home--" + building + "--" + room;
    }

    private static void requireSlug(String value, String what) {
        // 40 each: Casdoor's group name column holds 100 characters
        if (value == null || value.length() > MAX_SLUG || !SLUG_PATTERN.matcher(value).matches()) {
            throw ApiException.badRequest(what + " must be lower-case letters, digits and single hyphens, at most "
                    + MAX_SLUG + " characters");
        }
    }
}
