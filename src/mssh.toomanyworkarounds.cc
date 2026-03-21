#include <libssh2.h>
#include <liburing.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pwd.h>
#include <signal.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <termios.h>

#include <algorithm>
#include <iostream>
#include <stack>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "commas.h"
#include "get_nanoseconds.h"
#include "io_uring_wrapper.h"
#include "local_buffer.h"
#include "log.h"
#include "log_file.h"
#include "servers.h"
#include "stdin_helpers.h"
#include "string_helpers.h"
#include "string_view.h"

using namespace std::literals;

#define BUFF_SIZE 1024 * 64

enum ssh_state { CONNECTING, SHAKING, AUTHING, SENDING, RECEIVING, CLEANING, CLOSING, DONE };

std::string_view to_str(ssh_state st)
{
    switch (st) {
    case CONNECTING: return "CONNECTING"sv;
    case SHAKING: return "SHAKING"sv;
    case AUTHING: return "AUTHING"sv;
    case SENDING: return "SENDING"sv;
    case RECEIVING: return "RECEIVING"sv;
    case CLEANING: return "CLEANING"sv;
    case CLOSING: return "CLOSING"sv;
    case DONE: return "DONE"sv;
    default: return "unhandled"sv;
    };
}

static std::string s_user;
static std::string s_password;
static std::string s_cmd;

void get_username()
{
    uid_t uid = getuid(); // Get the real user ID of the calling process

    // Use getpwuid_r for thread safety and to manage buffer sizes
    struct passwd pwd;
    struct passwd *result;
    // Buffer for additional string data (e.g., username string)
    char buffer[4096]; 
    int s = getpwuid_r(uid, &pwd, buffer, sizeof(buffer), &result);

    if (result == nullptr)
    {
        if (s == 0)
        {
            ERROR << "User not found for uid: " << uid << ENDL;
        }
        else
        {
            errno = s;
            ERROR << "getpwuid_r failed: " << strerror(errno) << ENDL;
        }
        return;
    }

    s_user = pwd.pw_name;
}

std::string get_password(const char *prompt)
{
    struct termios oldt, newt;
    int fd = fileno(stdin);
    tcgetattr(fd, &oldt); // Save old terminal settings
    newt = oldt;
    newt.c_lflag &= ~ECHO; // Disable echo
    tcsetattr(fd, TCSAFLUSH, &newt); // Apply new settings

    std::string password;
    std::cout << prompt;
    std::getline(std::cin, password); // Read input

    tcsetattr(fd, TCSAFLUSH, &oldt); // Restore old settings
    std::cout << std::endl; // Print a newline after input

    return password;
}


ssize_t sendcb(libssh2_socket_t sockfd, const void *buffer, size_t length, int flags, void **abstract);
ssize_t recvcb(libssh2_socket_t sockfd, void *buffer, size_t length, int flags, void **abstract);

#define HOST_FD ", host: " << m_server->name() << ", m_fd: " << m_fd
    
class ssh_client
{
public:
    ssh_client(const dsy::server *srv, io_uring_wrapper<ssh_client> *iouring, int32_t *srv_cnt)
        :m_io_uring(iouring), m_server(srv), m_srv_cnt(srv_cnt)
    {
        // let the thread's loop call submit 
    }

    bool connect()
    {
        if (!m_start_connecting_ns)
            m_start_connecting_ns = get_nanoseconds();

        auto [fd, addr, addr_len] = m_server->get_socket();
        m_fd = fd;

        if (m_fd == -1)
        {
            ERROR << "get_socket()" << ENDL;
            return false;
        }

        m_io_uring->prep_connect(m_fd, addr, addr_len, this);
        m_pending++;
        m_state = ssh_state::CONNECTING;
        DEBUG(3) << "prepped connect" << HOST_FD << ENDL;
        return true;
    }
/*
libssh2 session handshake and other functions want to write and read directly to the socket
io_uring wants us to prep a write or read then submit
libssh2 allows callback(s) to be set for specific actions WRITE/READ
From search AI
Custom I/O Callbacks: libssh2 allows you to override its internal send and recv functions. You can provide callbacks that:

1. Return LIBSSH2_ERROR_EAGAIN immediately.
2. Queue an asynchronous IORING_OP_READ or IORING_OP_WRITE in the background.
3. Once the io_uring completion entry (CQE) is ready, you retry the libssh2 handshake call.

Looks like the callback functions receive and put char buffers from libssh2. It does not say if those buffers persist after the call.
So I'm thinking:
1. the WRITE callback should copy the data to be written to a buffer in the ssh_client object
2. the READ callback should push data into libssh2 from a buffer in the ssh_client


- set the callback(s)
    - QUESTION: are the read/write buffers pass from ssh2 to the callbacks persistent across calls? Can they be passed to io_uring?
    - libssh2_session_init_ex, accepts an abstract/void * to anything. 
      could be a ptr to the ssh_client or ??
      libssh2_session_init_ex(LIBSSH2_ALLOC_FUNC((*myalloc)), LIBSSH2_FREE_FUNC((*myfree)), LIBSSH2_REALLOC_FUNC((*myrealloc)), void *abstract);
    - the sendcb and recvcb are passed that same abstract/void *
      ssize_t sendcb(libssh2_socket_t sockfd, const void *buffer, size_t length, int flags, void **abstract)
      {
          ssh_client *client = (ssh_client*)*abstract;
          client->send_ssh_data(buffer, length, flags??);
             - calls m_io_uring->prep_write(......)
          return eagain
      }

      when io_uring_wrapper::process_events sees the successful write it calls libssh2_session_handshake again which should progress to the readcb
      loop calling libssh2_session_handshake until 0 is returned

  - call back should copy any data, then prep the read/write

call the handshake method in start_handshake
as we get io_uring events and are in the SHAKING state, call handshake method again and again until success
*/

    uint32_t start_handshake()
    {
        m_ssh_session = libssh2_session_init_ex(nullptr, nullptr, nullptr, this);

        if (!m_ssh_session)
        {
            ERROR << "Could not initialize SSH session" << HOST_FD << THIS << ENDL;
            m_state = ssh_state::DONE;
            return 0;
        }

        libssh2_trace(m_ssh_session, ~0);

        libssh2_session_callback_set2(m_ssh_session, LIBSSH2_CALLBACK_SEND, (libssh2_cb_generic*)sendcb);
        libssh2_session_callback_set2(m_ssh_session, LIBSSH2_CALLBACK_RECV, (libssh2_cb_generic*)recvcb);

        libssh2_session_set_blocking(m_ssh_session, 0); // zero == non-blocking, non-zero == blocking
TRACE << "calling libssh2_session_handshake" << HOST_FD << ENDL;
        int res = libssh2_session_handshake(m_ssh_session, m_fd);
        if (res == 0) // handshake completed
        {
            ERROR << "This cannot be, still needs to chat with the remote server" << ENDL;
            m_state = ssh_state::DONE;
            return 0;
        }
        else if (res != LIBSSH2_ERROR_EAGAIN)
        {
            ERROR << "handshake failed: " << res << HOST_FD << ENDL; 
            switch (res) {
            case LIBSSH2_ERROR_SOCKET_NONE: ERROR << "The socket is invalid." << ENDL; break;
            case LIBSSH2_ERROR_BANNER_RECV: ERROR << "LIBSSH2_ERROR_BANNER_RECV" << ENDL; break;
            case LIBSSH2_ERROR_BANNER_SEND: ERROR << "Unable to send banner to remote host." << ENDL; break;
            case LIBSSH2_ERROR_KEX_FAILURE: ERROR << "Encryption key exchange with the remote host failed." << ENDL; break;
            case LIBSSH2_ERROR_SOCKET_SEND: ERROR << "Unable to send data on socket." << ENDL; break;
            case LIBSSH2_ERROR_SOCKET_DISCONNECT: ERROR << "The socket was disconnected." << ENDL; break;
            case LIBSSH2_ERROR_PROTO: ERROR << "An invalid SSH protocol response was received on the socket." << ENDL; break;
            case LIBSSH2_ERROR_EAGAIN: ERROR << "Marked for non-blocking I/O but the call would block." << ENDL; break;
            }
            m_state = ssh_state::DONE;
            return 0;
        }
        else if (res == LIBSSH2_ERROR_EAGAIN)
        {
            DEBUG(3) << "got LIBSSH2_ERROR_EAGAIN" << HOST_FD << ENDL;
        }

        m_state = ssh_state::SHAKING;
        return 1;
    }

    uint32_t do_handshake()
    {
        int res = libssh2_session_handshake(m_ssh_session, m_fd);
        if (res == 0) // handshake completed
        {
            DEBUG(2) << "handshake completed successfully" << HOST_FD << ENDL;
            do_auth();
        }
        else if (res != LIBSSH2_ERROR_EAGAIN)
        {
            ERROR << "handshake failed: " << res << HOST_FD << ENDL; 
            m_state = ssh_state::DONE;
            return 0;
        }
        else if (res == LIBSSH2_ERROR_EAGAIN)
        {
            DEBUG(3) << "got LIBSSH2_ERROR_EAGAIN" << HOST_FD << ENDL;
        }
        return 1;
    }

    uint32_t do_auth()
    {
        m_state = ssh_state::AUTHING;
        if (s_user.size() && s_password.size())
        {
            // We could authenticate via password
            int rc = libssh2_userauth_password_ex(m_ssh_session,
                                                  s_user.data(), s_user.size(),
                                                  s_password.data(), s_password.size(),
                                                  nullptr);
            if (rc == LIBSSH2_ERROR_EAGAIN)
            {
                DEBUG(3) << "LIBSSH2_ERROR_EAGAIN" << HOST_FD << ENDL;
                return 1;
            }
            else if (rc)
            {
                ERROR << "Authentication by password failed for " << s_user << HOST_FD << ENDL;
                m_state = ssh_state::DONE;
                return 0;
            }
            else
            {
                DEBUG(3) << "password auth completed successfully" << HOST_FD << ENDL;
            }
        }
/*
        else
        {
            // Or by public key
            int rc = libssh2_userauth_publickey_fromfile(session, username,
                                                         pubkey, privkey,
                                                         password);
            if (rc == LIBSSH2_ERROR_EAGAIN)
            {
                DEBUG(3) << "LIBSSH2_ERROR_EAGAIN" << ENDL;
                return 1;
            }
            else if (rc)
            {
                ERROR << "Authentication by key failed." << ENDL;
                m_state = ssh_state::DONE;
                return 0;
            }
            else
            {
                m_state == ssh_state::SENDING;
            }
        }
*/
        write_cmd();
        return 1;
    }

    uint32_t write_cmd()
    {
        m_state = ssh_state::SENDING;

        if (!m_start_sending_ns)
            m_start_sending_ns = get_nanoseconds();

        if (!m_ssh_channel)
        {
            m_ssh_channel = libssh2_channel_open_session(m_ssh_session);
            if (!m_ssh_channel)
            {
                int last_res = libssh2_session_last_error(m_ssh_session, nullptr, nullptr, 0); 
                if (last_res == LIBSSH2_ERROR_EAGAIN)
                {
                    DEBUG(3) << "open_session, EAGAIN" << HOST_FD << ENDL;
                    return 0;
                }
                else
                {
                    ERROR << "libssh2_channel_open_session failed, " << last_res << HOST_FD << ENDL; 
                    m_state = ssh_state::DONE;
                    return 0;
                }
            }
            libssh2_channel_set_blocking(m_ssh_channel, 0);
        }

        int rc = libssh2_channel_exec(m_ssh_channel, s_cmd.data());
        if (rc == LIBSSH2_ERROR_EAGAIN)
        {
            DEBUG(3) << "channel_exec, EAGAIN" << HOST_FD << ENDL;
            return 0;
        }
        else if (rc < 0)
        {
            ERROR << "libssh2_channel_exec returned " << rc << HOST_FD << ENDL;
            return 0;
        }

        DEBUG(2) << "cmd was sent, cmd: " << s_cmd << HOST_FD << ENDL;
            
        read_response();

        return 0;
    }
    /*
       Some uglyness hear.
       1. channel read was not calling recv after receiving actual bytes.
          - fix: added second call to channel_read near bottom of methog
       2. channel read was calling the read callback then deciding EOF had been reached.
          that was leaving a read in the io_uring queue that never finished.
          - fix: while in RECEIVING state, delay preppng the read until after channel_read returns non-eof

    */
    
    uint32_t read_response()
    {
        DEBUG(3) << "m_pending: " << m_pending << ", m_bytes_received: " << m_bytes_received << HOST_FD << ENDL;

        m_state = ssh_state::RECEIVING;

        if (!m_start_reading_ns)
            m_start_reading_ns = get_nanoseconds();

        if (libssh2_channel_eof(m_ssh_channel))
        {
            // never seems to hit this condition
            DEBUG(2) << "libssh2_channel_read EOF" << HOST_FD << ENDL;
            m_state = ssh_state::DONE;
            return 0;
        }

        auto [buff, len] = m_buff.remaining();
        DEBUG(2) << "m_buff.size(): " << m_buff.size() << ", buff: " << uint64_t(buff) << ", len: " << len << HOST_FD << ENDL;
        ssize_t nread = libssh2_channel_read(m_ssh_channel, buff, len);
        DEBUG(2) << "nread: " << nread << ", m_pending: " << m_pending << ENDL;

        if (nread > 0)
        {
            m_buff.add_size(nread);
            process_response();
            //libssh2_channel_flush(m_ssh_channel);
        }

        if (nread < 0 && nread != LIBSSH2_ERROR_EAGAIN)
        {
            if(nread < 1)
                DEBUG(2) << "libssh2_channel_read returned " << nread << HOST_FD << ENDL;
            m_state = ssh_state::DONE;
        }
            

        DEBUG(2) << "total bytes: " << m_bytes_received << ", nread: " << nread << ", EOF = " << libssh2_channel_eof(m_ssh_channel) << HOST_FD << ENDL;

        if (!libssh2_channel_eof(m_ssh_channel) && m_delayed_read_buffer)
        {
            DEBUG(2) << "executing delayed read" << HOST_FD << ENDL;
            reserve_recv_buffer(m_delayed_read_length);
            m_io_uring->prep_read(m_fd, reinterpret_cast<char*>(m_delayed_read_buffer), m_delayed_read_length, -1, this);
            m_delayed_read_buffer = nullptr;
            m_pending++;
            m_res = INT32_MAX;
        }
        else
        {
            m_delayed_read_buffer = nullptr;
        }

        if (!nread || libssh2_channel_eof(m_ssh_channel))
        {
            DEBUG(2) << "nread == " << nread << ", EOF" << HOST_FD << ", nread: " << nread << ENDL;
            m_state = ssh_state::DONE;
        }

        if (m_state == ssh_state::RECEIVING && m_pending == 0)
        {
            DEBUG(2) << "calling libssh2_channel_read again after receving " << nread << " bytes" << HOST_FD << ENDL;
            m_delayed_read = false;
            auto [buff, len] = m_buff.remaining();
            DEBUG(2) << "m_buff.size(): " << m_buff.size() << ", buff: " << uint64_t(buff) << ", len: " << len << HOST_FD << ENDL;
            nread = libssh2_channel_read(m_ssh_channel, buff, len);
            m_delayed_read = true;
            DEBUG(2) << "libssh2_channel_read returned " << nread << " bytes read, m_pending: " << m_pending << HOST_FD << ENDL;
        }

        DEBUG(2) << "state: " << to_str(m_state) << ", m_pending: " << m_pending << ", m_bytes_received: " << m_bytes_received << HOST_FD << ENDL;
        return 0;
    }

    ssize_t send_ssh(const void *buffer, size_t length, int flags)
    {
        DEBUG(3) << "length: " << length << ", m_pending: " << m_pending << HOST_FD << ENDL;
        if (m_res != INT32_MAX)
        {
            DEBUG(3) << "returning " << m_res << HOST_FD << ENDL;
            return std::exchange(m_res, INT32_MAX);
        }

        m_io_uring->prep_write(m_fd, reinterpret_cast<const char*>(buffer), length, -1, this);
        m_pending++;
        m_res = INT32_MAX;

        DEBUG(3) << "prep'd a write, length: " << length
                 << ", returning -EAGAIN" << HOST_FD << ENDL;
        return -EAGAIN;
    }

    ssize_t recv_ssh(void *buffer, size_t length) 
    {
        DEBUG(3) << "length: " << length << ", m_pending: " << m_pending << HOST_FD << ENDL;
        if (m_res != INT32_MAX)
        {
            if (m_res >= 0)
            {
                // is actually copying into m_buff, that was passed to the channel_read function
                memcpy(buffer, m_recv_buffer, m_res);
                DEBUG(3) << to_str(m_state) << ", returning " << m_res << ", buffer: " << uint64_t(buffer) << ", length: " << m_res
                         << HOST_FD << ENDL;
            }
            return std::exchange(m_res, INT32_MAX);
        }

        // libssh2_channel_read will call the callback when EOF has already been reached
        // which was adding an uncompletable read in io_uring
        if (m_state == ssh_state::RECEIVING && m_ssh_channel && libssh2_channel_eof(m_ssh_channel))
        {
            DEBUG(3) << "EOF, return -EAGAIN" << ENDL;
            return -EAGAIN;
        }

        if (m_state == ssh_state::RECEIVING && m_delayed_read && m_ssh_channel && m_bytes_received)
        {
            m_delayed_read_buffer = buffer;
            m_delayed_read_length = length;
            DEBUG(3) << "delayed a read, buffer: " << uint64_t(buffer) << ", length: " << length << ", returning -EAGAIN" << HOST_FD << ENDL;
            return -EAGAIN;
        }

        reserve_recv_buffer(length);
        m_io_uring->prep_read(m_fd, reinterpret_cast<char*>(m_recv_buffer), length, -1, this);
        m_pending++;
        m_res = INT32_MAX;

        DEBUG(3) << "prep'd a read, buffer: " << uint64_t(buffer) << ", length: " << length << ", returning -EAGAIN" << HOST_FD << ENDL;
        return -EAGAIN;
    }

    // the body could be at end of headers or in m_buff so pass it in
    uint32_t process_response()
    {
        // read until EOF?
        m_bytes_received += m_buff.size();
        DEBUG(3) << "m_buff.size: " << m_buff.size() << ", m_bytes_received: " << m_bytes_received << ENDL; 

        //std::cout << m_server->name() << ' ' << m_buff.str(); 
        std::cout << m_buff.str(); 
        m_buff.clear();
        return 0;
    }

    uint32_t process_io_uring(int res)
    {
        if (!m_io_uring)
        {
            // was reset?? how to get here?
            ERROR << "m_io_uring is NULL, why/what/how?" << HOST_FD << THIS << ENDL;
            return 0;
        }

        m_pending--;

        using enum ssh_state;

        DEBUG(3) << "state: " << to_str(m_state) << ", res: " << res << ", m_pending: " << m_pending << HOST_FD << THIS << ENDL;
        switch (m_state) {
        case CONNECTING:
            if (res < 0)
            {
                ERROR << "connect failed: " << ::strerror(-res) << HOST_FD << THIS << ENDL;
                return connect();
            }
            m_state = ssh_state::SHAKING;
            DEBUG(3) << "got connection" << ", ns: " << commas(get_nanoseconds() - m_start_connecting_ns) << HOST_FD << ENDL;
            start_handshake();
            break;
        case SHAKING:
            m_res = res;
            // calling do_handshake repeatedly, res/m_res is the result from the io_uring operation a read or write
            // now we need to call do_handshake to let libssh2 see the results of that read/write
            do_handshake();
            break;
        case AUTHING:
            m_res = res;
            do_auth();
            break;
        case SENDING:
            m_res = res;
            write_cmd();
            break;
        case RECEIVING:
            m_res = res;
            read_response();
            break;
        case CLEANING:
            m_io_uring->prep_close(m_fd, this);
            m_pending++;
            m_state = ssh_state::CLOSING;
            break;
        case CLOSING:
            DEBUG(1) << "connection closed, now what??" << HOST_FD << ENDL;
            if (m_srv_cnt)
                (*m_srv_cnt)--;
            break;
        default:
            ERROR << "Unhandled state" << ENDL;
        }

        if (m_state == ssh_state::DONE)
        {
            DEBUG(1) << "ssh session is done" << HOST_FD << ", bytes received: " << m_bytes_received << ENDL;
            m_state = ssh_state::CLEANING;
        }
            
        return 0;
    }

    ssh_state state() const { return m_state; }
    std::string_view state_str() const { return to_str(m_state); }

    void close()
    {
        if (m_fd >= 0)
        {
            DEBUG(3) << "m_fd: " << m_fd << THIS << ENDL;
            ::close(m_fd);
            m_fd = -1;
        }
    }

    void reserve_recv_buffer(uint64_t length)
    {
        if (length > m_recv_buffer_length)
        {
            DEBUG(1) << "re-allocating buffer to " << commas(length) << " bytes" << ENDL;
            delete m_recv_buffer;
            m_recv_buffer = new char[length + 1];
            m_recv_buffer_length = length;
        }
    }

private:
    int m_fd = -1;
    int m_res = INT32_MAX;
    io_uring_wrapper<ssh_client> *m_io_uring;
    int32_t *m_srv_cnt = nullptr;
    int32_t m_pending = 0;
    const dsy::server *m_server = nullptr;
    ssh_state m_state = ssh_state::CONNECTING;
    local_buffer<char, BUFF_SIZE> m_buff;

    char *m_recv_buffer = nullptr;
    uint64_t m_recv_buffer_length = 0;
    uint64_t m_bytes_received = 0;
    bool m_delayed_read = true;
    void *m_delayed_read_buffer = 0;
    uint64_t m_delayed_read_length = 0;

    uint64_t m_start_connecting_ns = 0;
    uint64_t m_start_sending_ns = 0;
    uint64_t m_start_reading_ns = 0;
    uint64_t m_done_ns = 0;

    LIBSSH2_SESSION *m_ssh_session = nullptr;
    LIBSSH2_CHANNEL *m_ssh_channel = nullptr;
};

ssize_t sendcb(libssh2_socket_t sockfd, const void *buffer, size_t length, int flags, void **abstract)
{
    if (!abstract)
    {
        ERROR << "abstract ** is NULL, sockfd: " << sockfd << ", length: " << length << ENDL;
        return -1;
    }

    if (sockfd < 0)
    {
        ERROR << "sockfd: " << sockfd << ", length: " << length << ", abstract: " << uint64_t(abstract) << ENDL;
        return -1;
    }

    ssh_client *client = reinterpret_cast<ssh_client*>(*abstract);

    if (!client)
    {
        ERROR << "client is NULL" << ENDL;
        return -1;
    }

    return client->send_ssh(buffer, length, flags);
}

ssize_t recvcb(libssh2_socket_t sockfd, void *buffer, size_t length, int flags, void **abstract) 
{
    DEBUG(3) << "fd: " << sockfd << ", length: " << length << ", buffer: " << uint64_t(buffer) << ENDL;

    if (!abstract)
    {
        ERROR << "abstract ** is NULL, sockfd: " << sockfd << ", length: " << length << ENDL;
        return -1;
    }

    if (sockfd < 0)
    {
        ERROR << "sockfd: " << sockfd << ", length: " << length << ", abstract: " << uint64_t(abstract) << ENDL;
        return -1;
    }

    ssh_client *client = reinterpret_cast<ssh_client*>(*abstract);

    if (!client)
    {
        ERROR << "client is NULL" << ENDL;
        return -1;
    }

    return client->recv_ssh(buffer, length);
}

dsy::servers s_servers;

void ssh_thread(uint32_t each)
{
    io_uring_wrapper<ssh_client> my_io_uring(each * 2, each);
    bool more_servers = true;
    std::vector<ssh_client*> clients; // could just leak the pointers as long as it is a cmd line tool
                                      // if it became a daemon they would need deleted or reused
    clients.reserve(each * 10);
    int32_t srv_cnt = 0;

    while (more_servers || (srv_cnt && my_io_uring.pending()))
    {
        while (more_servers && my_io_uring.pending() < each)
        {
            const dsy::server *pserv = s_servers.get_server();
            if (!pserv)
            {
                more_servers = false;
            }
            else
            {
                DEBUG(1) << "creating ssh_client, cmd: " << s_cmd << ENDL;
                srv_cnt++;
                ssh_client *client = new ssh_client(pserv, &my_io_uring, &srv_cnt);
                client->connect();
                clients.push_back(client);
            }
        }
        my_io_uring.process_events();

        my_io_uring.submit();
    }
}


int main (int argc, char **argv)
{
    int  rc = libssh2_init(0);
    if (rc)
    {
        ERROR << "libssh2_init failed" << ENDL;
        return 0;
    }


    uint32_t queue_depth = 500; // use queue_depth as a batch size to complete <cnt> requests
    // get servers buffer from --servers=<srvs> or read stdin
    // use dsy::servers for serializing servers in/out and resolution
    // start N threads, each thread processes up to S simultaneous servers/cmds



    std::string port("22");
    uint16_t uport = 22;
    uint32_t thread_cnt = 1;
    uint32_t each = 100;

    for (int i = 1; i < argc; i++)
    {
        auto [key, val] = split(std::string_view(argv[i]), '=');
        if (key == "--queue-depth"sv)
        {
            if (!aton(val, queue_depth))
            {
                ERROR << "Failed to convert '" << val << "' to a queue depth" << ENDL;
            } 
        }
        else if (key == "--debug"sv)
        {
            s_debug_level = aton(val);
        }
        else if (key == "--port"sv)
        {
            port = val;
            val.aton(uport);
        }
        else if (key == "--cmd"sv)
        {
            s_cmd = val;
        }
        else if (key == "--threads"sv)
        {
            thread_cnt = aton(val);
        }
        else if (key == "--each"sv)
        {
            each = aton(val);
        }
        else if (key == "--user"sv)
        {
TRACE << "--user" << ENDL;
            s_user = val;
            if (s_user.empty())
                get_username();
        }
    }

    bool use_stdin = false;

    s_servers.unpersist_servers("dns.cached");

    io_uring_wrapper<ssh_client> iouring(queue_depth * 2);

    for (int i = 1; i < argc; i++)
    {
        auto [key, val] = split(std::string_view(argv[i]), '=');
        if (key == "--servers"sv)
        {
            if (val == "stdin"sv)
                use_stdin = true;
            else
                s_servers.add_servers(val, uport);
        }
    }

    std::string sbuff;

    if (use_stdin || (s_servers.empty() && stdin_has_data()))
    {
        read_stdin(sbuff);
        if (sbuff.size())
            TRACE << "cin servers: " << sbuff << ENDL;
        s_servers.add_servers(sbuff, uport);
    }

    if (s_servers.empty())
    {
        ERROR << "No servers found" << ENDL;
        exit(1);
    }

    if (s_user.size())
    {
        s_password = "n0tch0ck"sv;//get_password("password:");
    }

    std::vector<std::thread*> threads;

    for (uint32_t i = 0; i < thread_cnt; i++)
    {
        DEBUG(1) << "thread: " << i << ", each: " << each << ENDL;
        threads.push_back(new std::thread(ssh_thread, each));
    }

    uint64_t start = get_nanoseconds();
    s_servers.resolve_addrs();

    // ssh uses encryption which consumes a lot of cpu so we will be cpu bound
    // create a thread pool, each thread process up to --each=<each> ssh connections/requests simultaneously
    // when a thread has capacity for mor connections it asks s_servers for a server

    for (auto thrd : threads)
    {
        if (thrd->joinable())
            thrd->join();
    }

    
    s_servers.persist_servers("dns.cached", 120);
    uint64_t end = get_nanoseconds();

    uint64_t total = end - start;

    TRACE << "total ns: " << commas(total) << ENDL;
}
