// Each test spawns the built binary.

#include <gtest/gtest.h>

#include "canned_server.hpp"
#include "temp_dir.hpp"

#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using v2xpki::test::CannedServer;
using v2xpki::test::ok;

namespace {

constexpr const char* kRcaHid8 = "3B49ECA411F89706";

struct CliRun {
    int exit_code = -1;
    std::string out;
};

std::vector<uint8_t> read_bytes(const fs::path& path) {
    std::ifstream f(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()};
}

std::vector<uint8_t> fixture(const std::string& name) {
    return read_bytes(fs::path(FIXTURE_DIR) / name);
}

std::string fixture_path(const std::string& name) {
    return (fs::path(FIXTURE_DIR) / name).string();
}

void write_bytes(const fs::path& path, const std::vector<uint8_t>& bytes) {
    std::ofstream f(path, std::ios::binary);
    f.write(reinterpret_cast<const char*>(bytes.data()),
            static_cast<std::streamsize>(bytes.size()));
}

CliRun run_cli(const fs::path& dir, std::vector<std::string> args) {
    args.insert(args.begin(), V2XPKI_CLI_BINARY);
    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (auto& arg : args)
        argv.push_back(arg.data());
    argv.push_back(nullptr);

    const auto stdout_path = (dir / "stdout").string();
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, stdout_path.c_str(),
                                     O_WRONLY | O_CREAT | O_TRUNC, 0600);
    pid_t pid = 0;
    const int spawned = posix_spawn(&pid, argv[0], &actions, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&actions);

    CliRun run;
    int status = 0;
    if (spawned != 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return run;
    run.exit_code = WEXITSTATUS(status);
    const auto out = read_bytes(stdout_path);
    run.out.assign(out.begin(), out.end());
    return run;
}

bool has_field(const CliRun& run, const std::string& field) {
    return run.out.find(field) != std::string::npos;
}

} // namespace

class CliTest : public ::testing::Test {
protected:
    v2xpki::test::TempDir tmp_{"v2xpki_cli_test"};
    std::string rca_ = fixture_path("rca-bp384r1.coer");
};

TEST_F(CliTest, VerifyHid8WithoutAnExpectedValueReportsTheHid8) {
    auto run = run_cli(tmp_.path(), {"verify-hid8", "--json", "--cert-path", rca_});
    EXPECT_EQ(run.exit_code, 0);
    EXPECT_TRUE(has_field(run, "\"hid8\":\"" + std::string(kRcaHid8) + "\""));
}

TEST_F(CliTest, VerifyHid8AcceptsTheCertificateHid8) {
    auto run = run_cli(tmp_.path(),
                       {"verify-hid8", "--json", "--cert-path", rca_, "--hid8", kRcaHid8});
    EXPECT_EQ(run.exit_code, 0);
    EXPECT_TRUE(has_field(run, "\"match\":true"));
}

TEST_F(CliTest, VerifyHid8IgnoresTheCaseOfTheExpectedValue) {
    auto run = run_cli(tmp_.path(), {"verify-hid8", "--json", "--cert-path", rca_, "--hid8",
                                     "3b49eca411f89706"});
    EXPECT_EQ(run.exit_code, 0);
    EXPECT_TRUE(has_field(run, "\"match\":true"));
}

TEST_F(CliTest, VerifyHid8FailsOnAnotherHid8) {
    auto run = run_cli(tmp_.path(), {"verify-hid8", "--json", "--cert-path", rca_, "--hid8",
                                     "3B49ECA411F89707"});
    EXPECT_EQ(run.exit_code, 1);
    EXPECT_TRUE(has_field(run, "\"match\":false"));
}

TEST_F(CliTest, VerifyHid8FailsOnAnExpectedValueLongerThanSixteenDigits) {
    auto run = run_cli(tmp_.path(),
                       {"verify-hid8", "--cert-path", rca_, "--hid8", std::string(kRcaHid8) + "0"});
    EXPECT_EQ(run.exit_code, 1);
}

TEST_F(CliTest, VerifyHid8FailsOnAnInvalidCertificate) {
    const auto rca = fixture("rca-bp384r1.coer");
    const auto truncated = tmp_.path() / "truncated.coer";
    write_bytes(truncated,
                {rca.begin(), rca.begin() + static_cast<std::ptrdiff_t>(rca.size() / 2)});

    auto run = run_cli(tmp_.path(), {"verify-hid8", "--json", "--cert-path", truncated.string()});
    EXPECT_EQ(run.exit_code, 1);
    EXPECT_TRUE(has_field(run, "\"valid\":false"));
}

TEST_F(CliTest, LookupCertWritesTheCertificateToOut) {
    const auto rca = fixture("rca-bp384r1.coer");
    CannedServer server(ok(rca));
    const auto out = tmp_.path() / "lookup.coer";

    auto run = run_cli(tmp_.path(), {"lookup-cert", "--pki-url", server.url(), "--hid8", kRcaHid8,
                                     "--out", out.string()});
    EXPECT_EQ(run.exit_code, 0);
    EXPECT_EQ(read_bytes(out), rca);
}

TEST_F(CliTest, LookupCertFailsWhenOutCannotBeWritten) {
    CannedServer server(ok(fixture("rca-bp384r1.coer")));
    const auto out = tmp_.path() / "absent" / "lookup.coer";

    auto run = run_cli(tmp_.path(), {"lookup-cert", "--pki-url", server.url(), "--hid8", kRcaHid8,
                                     "--out", out.string()});
    EXPECT_EQ(run.exit_code, 1);
}

TEST_F(CliTest, FetchEctlWritesTheEctlToOut) {
    const auto ectl = fixture("l0-ectl-8FFE810BDB0D71E6.coer");
    CannedServer server(ok(ectl));
    const auto out = tmp_.path() / "ectl.coer";

    auto run = run_cli(tmp_.path(),
                       {"fetch-ectl", "--pki-url", server.url(), "--out", out.string()});
    EXPECT_EQ(run.exit_code, 0);
    EXPECT_EQ(read_bytes(out), ectl);
}

TEST_F(CliTest, FetchEctlFailsWhenOutCannotBeWritten) {
    CannedServer server(ok(fixture("l0-ectl-8FFE810BDB0D71E6.coer")));
    const auto out = tmp_.path() / "absent" / "ectl.coer";

    auto run = run_cli(tmp_.path(),
                       {"fetch-ectl", "--pki-url", server.url(), "--out", out.string()});
    EXPECT_EQ(run.exit_code, 1);
}

TEST_F(CliTest, EnrolStopsWhenATrustCertificateCannotBeWritten) {
    const auto ea = fixture("subject-p256-by-bp384r1.coer");
    const auto rca = fixture("rca-bp384r1.coer");
    CannedServer server(std::vector<std::string>{ok(ea), ok(rca), ok({})});
    const auto ks = tmp_.path() / "ks";
    fs::create_directories(ks / "trust" / "rca.cert");

    auto run = run_cli(tmp_.path(),
                       {"enrol", "--pki-url", server.url(), "--keystore-dir", ks.string()});
    EXPECT_EQ(run.exit_code, 1);
    EXPECT_EQ(server.hits(), 2);
}

TEST_F(CliTest, EnrolStopsWhenTheCanonicalIdCannotBeWritten) {
    const auto ea = fixture("subject-p256-by-bp384r1.coer");
    const auto rca = fixture("rca-bp384r1.coer");
    CannedServer server(std::vector<std::string>{ok(ea), ok(rca), ok({})});
    const auto ks = tmp_.path() / "ks";
    fs::create_directories(ks / "canonical.id");

    auto run = run_cli(tmp_.path(),
                       {"enrol", "--pki-url", server.url(), "--keystore-dir", ks.string()});
    EXPECT_EQ(run.exit_code, 1);
    EXPECT_EQ(server.hits(), 2);
}

TEST_F(CliTest, RequestAtStopsWhenATrustCertificateCannotBeWritten) {
    const auto rca = fixture("rca-bp384r1.coer");
    CannedServer server(ok(rca));
    const auto ks = tmp_.path() / "ks";
    fs::create_directories(ks / "trust" / "aa.cert");

    auto run = run_cli(tmp_.path(), {"request-at", "--privacy", "no-privacy", "--pki-url",
                                     server.url(), "--keystore-dir", ks.string()});
    EXPECT_EQ(run.exit_code, 1);
    EXPECT_EQ(server.hits(), 2);
}
