package net.hugmesh.adminbff.contentedit;

import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Collection;
import java.util.Map;
import java.util.Optional;

/**
 * The Docker lane's writer: no repository and no ArgoCD, so the files go into the by-Host folder
 * the local stack's front door already serves (the Studio writes the same place). Files are
 * written atomically and every path is confined under the configured root.
 */
public class LocalFolderWriter implements RepoWriter {

    private final Path root;

    public LocalFolderWriter(Path root) {
        this.root = root.toAbsolutePath().normalize();
    }

    @Override
    public String mode() {
        return "local-folder";
    }

    private Path resolve(Location where, String logical) {
        if (!RepoWriter.safePath(logical) || !RepoWriter.safePath(where.localSubdir())) {
            throw new IllegalArgumentException("unsafe path");
        }
        Path p = root.resolve(where.localSubdir()).resolve(logical).normalize();
        if (!p.startsWith(root)) {
            throw new IllegalArgumentException("unsafe path");
        }
        return p;
    }

    @Override
    public Mono<Optional<String>> read(Location where, String logicalPath) {
        return Mono.fromCallable(() -> {
            Path p = resolve(where, logicalPath);
            return Files.isRegularFile(p) ? Optional.of(Files.readString(p, StandardCharsets.UTF_8))
                    : Optional.<String>empty();
        }).subscribeOn(Schedulers.boundedElastic());
    }

    @Override
    public Mono<Result> propose(Location where, Map<String, String> files, Collection<String> deletes,
                                String title, String body) {
        return Mono.fromCallable(() -> writeAll(where, files, deletes))
                .subscribeOn(Schedulers.boundedElastic()).onErrorMap(IOException.class,
                        e -> new IllegalStateException("could not write the files", e));
    }

    /** Write and delete under {@code where}, each file atomically. Every path is resolved first,
     *  so an unsafe path writes nothing at all. */
    private Result writeAll(Location where, Map<String, String> files, Collection<String> deletes)
            throws IOException {
        Map<Path, String> writes = new java.util.LinkedHashMap<>();
        files.forEach((k, v) -> writes.put(resolve(where, k), v));
        java.util.List<Path> removes = deletes.stream().map(d -> resolve(where, d)).toList();
        for (Map.Entry<Path, String> e : writes.entrySet()) {
            Files.createDirectories(e.getKey().getParent());
            Path tmp = Files.createTempFile(e.getKey().getParent(), ".edit-", ".tmp");
            try {
                Files.writeString(tmp, e.getValue(), StandardCharsets.UTF_8);
                Files.move(tmp, e.getKey(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } finally {
                Files.deleteIfExists(tmp);
            }
        }
        for (Path p : removes) {
            Files.deleteIfExists(p);
        }
        return new Result("local-folder", root.resolve(where.localSubdir()).toString());
    }
}
