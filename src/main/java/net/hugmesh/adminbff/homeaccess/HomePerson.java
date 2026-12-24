package net.hugmesh.adminbff.homeaccess;

/**
 * Someone who may use a room.
 *
 * @param username      their Casdoor username
 * @param displayName   the name to show
 * @param wholeBuilding true when they hold the whole building, not only this room
 * @param homeRole      false when they hold no role that opens the home app, so the room grant has
 *                      no effect until an administrator gives them one
 */
public record HomePerson(String username, String displayName, boolean wholeBuilding, boolean homeRole) {
}
