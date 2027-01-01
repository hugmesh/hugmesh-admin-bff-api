package net.hugmesh.adminbff.imagegen;

import net.hugmesh.adminbff.sshkey.OpenSshP384;

/**
 * Mints a per-build SSH HOST identity (hugmesh-generator#368): an ECDSA P-384 keypair in the
 * formats the build worker and OpenSSH read. Nothing here is logged or persisted; the caller puts
 * the private half into a per-build Kubernetes Secret and the public half is derived again by the
 * worker from the mount ({@code ssh-keygen -y -f}).
 */
final class HostKeyGenerator {

    record HostKey(String privatePem, String publicLine) { }

    private HostKeyGenerator() { }

    static HostKey generate(String comment) {
        OpenSshP384 k = OpenSshP384.generate(comment);
        return new HostKey(new String(k.takePrivatePem()), k.publicLine());
    }
}
