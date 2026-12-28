#pragma once

#include "ugarit/libugarit.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using SocketHandle = SOCKET;
inline constexpr SocketHandle kInvalidSocket = INVALID_SOCKET;
#else
#include <sys/socket.h>
using SocketHandle = int;
inline constexpr SocketHandle kInvalidSocket = -1;
#endif

#include <openssl/ssl.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::connectors::mysqlproxy {

// What the client and the proxy can do. The bits of the MySQL protocol.
enum Capability : std::uint32_t {
    kLongPassword = 1U,
    kFoundRows = 1U << 1U,
    kLongFlag = 1U << 2U,
    kConnectWithDb = 1U << 3U,
    kProtocol41 = 1U << 9U,
    kInteractive = 1U << 10U,
    kSsl = 1U << 11U,
    kTransactions = 1U << 13U,
    kSecureConnection = 1U << 15U,
    kMultiStatements = 1U << 16U,
    kMultiResults = 1U << 17U,
    kPsMultiResults = 1U << 18U,
    kPluginAuth = 1U << 19U,
    kConnectAttrs = 1U << 20U,
    kPluginAuthLenenc = 1U << 21U,
    kDeprecateEof = 1U << 24U
};

enum ServerStatus : std::uint16_t { kInTransaction = 1, kAutocommit = 2, kMoreResults = 8, kNoBackslashEscapes = 512 };

enum FieldType : std::uint8_t {
    kFloat = 4,
    kTiny = 1,
    kShort = 2,
    kLong = 3,
    kDouble = 5,
    kNull = 6,
    kTimestamp = 7,
    kLongLong = 8,
    kInt24 = 9,
    kDate = 10,
    kTime = 11,
    kDateTime = 12,
    kYear = 13,
    kVarchar = 15,
    kBit = 16,
    kJson = 245,
    kNewDecimal = 246,
    kEnum = 247,
    kSet = 248,
    kTinyBlob = 249,
    kMediumBlob = 250,
    kLongBlob = 251,
    kBlob = 252,
    kVarString = 253,
    kString = 254,
    kGeometry = 255
};

enum FieldFlag : std::uint16_t { kNotNull = 1, kPrimaryKey = 2, kUniqueKey = 4, kMultipleKey = 8, kBlobFlag = 16, kUnsigned = 32, kBinary = 128, kAutoIncrement = 512, kNumeric = 32768 };

inline constexpr std::uint16_t kUtf8 = 255; // utf8mb4_0900_ai_ci
inline constexpr std::uint16_t kBinaryCharset = 63;

struct Column {
    std::string name;
    std::uint8_t type = kVarString;
    std::uint16_t charset = kUtf8;
    std::uint32_t length = 1024;
    std::uint16_t flags = 0;
    std::uint8_t decimals = 0;
    std::string schema;
    std::string table;
    std::string org_table;
    std::string org_name;
};

using Row = std::vector<std::optional<std::string>>;

struct Result {
    std::uint16_t code = 0; // the error number, 0 is success
    std::string sqlstate;
    std::string message;    // of the error, or the info of a statement without rows
    bool has_rows = false;
    std::vector<Column> cols;
    std::vector<Row> rows;
    std::uint64_t affected = 0;
    std::uint64_t last_id = 0;

    [[nodiscard]] bool ok() const { return code == 0; }
};

Result failure(std::uint16_t code, std::string sqlstate, std::string message);

// A connection to a client: packets of the MySQL protocol, with or without TLS.
class Channel {
public:
    explicit Channel(SocketHandle sock);
    ~Channel();
    Channel(const Channel &) = delete;
    Channel &operator=(const Channel &) = delete;

    // Reads one packet, also when it comes in parts of 16 MiB. False when the connection ends or the packet is too long.
    bool read(std::string &packet, std::size_t longest);
    // Collects a packet until flush.
    void write(std::string_view payload);
    bool flush();
    // The next packet starts a new command.
    void restart() { sequence_ = 0; }
    bool start_tls(SSL_CTX *context);
    [[nodiscard]] bool secure() const { return ssl_ != nullptr; }
    [[nodiscard]] std::string cipher() const { return ssl_ != nullptr ? SSL_get_cipher_name(ssl_) : ""; }
    [[nodiscard]] bool good() const { return good_; }
    // From now on reads end after so many seconds in all. 0 is without end.
    void set_deadline(int seconds);
    // Ends the connection from another thread.
    void end();

private:
    bool wait_for_data();
    bool read_bytes(char *to, std::size_t n);
    bool write_bytes(const char *from, std::size_t n);

    SocketHandle sock_;
    SSL *ssl_ = nullptr;
    std::uint8_t sequence_ = 0;
    std::string pending_;
    bool good_ = true;
    std::atomic<bool> ended_{false};
    std::optional<std::chrono::steady_clock::time_point> deadline_;
};

void close_socket(SocketHandle sock) noexcept;

// Little-endian numbers and texts with their length in front
void put_int(std::string &out, std::uint64_t v, int bytes);
void put_length(std::string &out, std::uint64_t v);
void put_text(std::string &out, std::string_view s);

// Reads the parts of a packet. After the end every value is empty, and good() is false.
class Reader {
public:
    explicit Reader(std::string_view data) : data_(data) {}
    std::uint64_t integer(std::size_t bytes);
    std::uint64_t length();
    std::string_view bytes(std::uint64_t n);
    std::string_view text() { return bytes(length()); }
    std::string_view until_zero();
    std::string_view rest() { return bytes(data_.size()); }
    [[nodiscard]] std::size_t left() const { return data_.size(); }
    [[nodiscard]] bool good() const { return good_; }

private:
    std::string_view data_;
    bool good_ = true;
};

void send_ok(Channel &to, std::uint32_t capabilities, std::uint16_t status, const Result &r, bool ends_rows = false);
void send_error(Channel &to, std::uint32_t capabilities, const Result &r);
// The columns and rows, up to and with the packet that ends them.
void send_columns(Channel &to, const std::vector<Column> &cols);
bool send_rows(Channel &to, std::uint32_t capabilities, std::uint16_t status, const Result &r, bool binary);
void send_eof(Channel &to, std::uint16_t status);
std::string column_packet(const Column &c);

} // namespace ugarit::connectors::mysqlproxy
