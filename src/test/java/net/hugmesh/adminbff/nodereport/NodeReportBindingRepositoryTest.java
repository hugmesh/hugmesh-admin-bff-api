package net.hugmesh.adminbff.nodereport;

import net.hugmesh.adminbff.support.TestDatabaseConfig;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.r2dbc.test.autoconfigure.DataR2dbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.test.context.ActiveProfiles;
import reactor.test.StepVerifier;

import static org.assertj.core.api.Assertions.assertThat;

/** Changelog 440's node_report_binding: one machine key per client and one client per machine key. */
@DataR2dbcTest
@Import(TestDatabaseConfig.class)
@ActiveProfiles("test")
class NodeReportBindingRepositoryTest {

    @Autowired DatabaseClient db;

    @BeforeEach
    void clear() {
        db.sql("DELETE FROM node_report_binding").fetch().rowsUpdated().block();
    }

    @Test
    void bind_thenLookUpBothWays() {
        NodeReportBindingRepository repo = new NodeReportBindingRepository(db);
        assertThat(repo.machineKeyOf("node-report-a").block()).isNull();
        repo.bind("node-report-a", "nodekey:A").block();
        assertThat(repo.machineKeyOf("node-report-a").block()).isEqualTo("nodekey:A");
        assertThat(repo.clientOf("nodekey:A").block()).isEqualTo("node-report-a");
    }

    @Test
    void aClientCannotBeBoundTwice_andAMachineKeyCannotHaveTwoClients() {
        NodeReportBindingRepository repo = new NodeReportBindingRepository(db);
        repo.bind("node-report-a", "nodekey:A").block();
        StepVerifier.create(repo.bind("node-report-a", "nodekey:B")).expectError().verify();
        StepVerifier.create(repo.bind("node-report-b", "nodekey:A")).expectError().verify();
        assertThat(repo.machineKeyOf("node-report-a").block()).isEqualTo("nodekey:A");
        assertThat(repo.machineKeyOf("node-report-b").block()).isNull();
    }
}
