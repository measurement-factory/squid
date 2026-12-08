/*
 * Copyright (C) 1996-2026 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

#include "squid.h"

#include "anyp/Uri.h"
#include "base/CharacterSet.h"
#include "base/TextException.h"
#include "compat/cppunit.h"
#include "debug/Stream.h"
#include "http/MethodType.h"
#include "http/RequestMethod.h"
#include "sbuf/Stream.h"
#include "unitTestMain.h"

#include <cppunit/TestAssert.h>
#include <sstream>

/*
 * test the Anyp::Uri-related classes
 */

class TestUri : public CPPUNIT_NS::TestFixture
{
    CPPUNIT_TEST_SUITE(TestUri);
    CPPUNIT_TEST(testConstructScheme);
    CPPUNIT_TEST(testDefaultConstructor);
    CPPUNIT_TEST(testEncoding);
    CPPUNIT_TEST(testUserInfo);
    CPPUNIT_TEST_SUITE_END();

protected:
    void testConstructScheme();
    void testDefaultConstructor();
    void testEncoding();
    void testUserInfo();
    void testUserInfoWithScheme(const SBuf &scheme, AnyP::UserInfoAllowed userInfoAllowedByScheme);
};
CPPUNIT_TEST_SUITE_REGISTRATION(TestUri);

/// customizes our test setup
class MyTestProgram: public TestProgram
{
public:
    /* TestProgram API */
    void startup() override;
};

void
MyTestProgram::startup()
{
    Mem::Init();
    AnyP::UriScheme::Init();
}

/*
 * we can construct a URL with a AnyP::UriScheme.
 * This creates a URL for that scheme.
 */
void
TestUri::testConstructScheme()
{
    AnyP::UriScheme empty_scheme;
    AnyP::Uri protoless_url(AnyP::PROTO_NONE);
    CPPUNIT_ASSERT_EQUAL(empty_scheme, protoless_url.getScheme());

    AnyP::UriScheme ftp_scheme(AnyP::PROTO_FTP);
    AnyP::Uri ftp_url(AnyP::PROTO_FTP);
    CPPUNIT_ASSERT_EQUAL(ftp_scheme, ftp_url.getScheme());
}

// tests decoding of URLs with percent-encoded userinfo
void
TestUri::testUserInfo()
{
    TestUri::testUserInfoWithScheme(SBuf("https://"), AnyP::UserInfoAllowed::off);
    TestUri::testUserInfoWithScheme(SBuf("http://"), AnyP::UserInfoAllowed::off);
    TestUri::testUserInfoWithScheme(SBuf("ftp://"), AnyP::UserInfoAllowed::on);
    TestUri::testUserInfoWithScheme(SBuf("custom://"), AnyP::UserInfoAllowed::on);
}

void
TestUri::testUserInfoWithScheme(const SBuf &scheme, const AnyP::UserInfoAllowed userInfoAllowedByScheme)
{
    SBuf urlWithoutUserInfo(scheme);
    urlWithoutUserInfo.append(SBuf("localhost:8080/path"));
    SBuf urlWithUserInfo(scheme);
    urlWithUserInfo.append(SBuf("admin%2F:secret@localhost:8080/path"));

    AnyP::Uri uri;
    CPPUNIT_ASSERT(uri.parse(Http::METHOD_GET, urlWithUserInfo));
    auto url = uri.absolute(AnyP::UserInfoAllowed::off); // prohibit userinfo explicitly
    CPPUNIT_ASSERT_EQUAL(url, urlWithoutUserInfo);

    if (userInfoAllowedByScheme == AnyP::UserInfoAllowed::on) {
        url = uri.absolute(); // allowed by default
        CPPUNIT_ASSERT_EQUAL(url, urlWithUserInfo);
    }
}

/*
 * a default constructed URL has scheme "NONE".
 * Also, we should be able to use new and delete on
 * scheme instances.
 */
void
TestUri::testDefaultConstructor()
{
    AnyP::UriScheme aScheme;
    AnyP::Uri aUrl;
    CPPUNIT_ASSERT_EQUAL(aScheme, aUrl.getScheme());

    auto *urlPointer = new AnyP::Uri;
    CPPUNIT_ASSERT(urlPointer != nullptr);
    delete urlPointer;
}

void
TestUri::testEncoding()
{
    const std::vector< std::pair<SBuf, SBuf> > basicTestCases = {
        {SBuf(""), SBuf("")},
        {SBuf("foo"), SBuf("foo")},
        {SBuf("%"), SBuf("%25")},
        {SBuf("%foo"), SBuf("%25foo")},
        {SBuf("foo%"), SBuf("foo%25")},
        {SBuf("fo%o"), SBuf("fo%25o")},
        {SBuf("fo%%o"), SBuf("fo%25%25o")},
        {SBuf("fo o"), SBuf("fo%20o")},
        {SBuf("?1"), SBuf("%3F1")},
        {SBuf("\377"), SBuf("%FF")},
    };

    for (const auto &testCase: basicTestCases) {
        const auto decoded = AnyP::Uri::Decode(testCase.second);
        CPPUNIT_ASSERT(decoded);
        CPPUNIT_ASSERT_EQUAL(testCase.first, *decoded);
        CPPUNIT_ASSERT_EQUAL(testCase.second, AnyP::Uri::Encode(testCase.first, CharacterSet::RFC3986_UNRESERVED()));
    };

    const auto invalidEncodings = {
        SBuf("%"),
        SBuf("%%"),
        SBuf("%%%"),
        SBuf("%0"),
        SBuf("%00"),
        SBuf("%1"),
        SBuf("%1Z"),
        SBuf("%1\000", 2),
        SBuf("%1\377"),
        SBuf("%\0002", 3),
        SBuf("%\3772"),
    };

    for (const auto &invalidEncoding: invalidEncodings) {
        // test various input positions of an invalid escape sequence
        CPPUNIT_ASSERT(!AnyP::Uri::Decode(invalidEncoding));
        CPPUNIT_ASSERT(!AnyP::Uri::Decode(ToSBuf("word", invalidEncoding)));
        CPPUNIT_ASSERT(!AnyP::Uri::Decode(ToSBuf(invalidEncoding, "word")));
        CPPUNIT_ASSERT(!AnyP::Uri::Decode(ToSBuf("word", invalidEncoding, "word")));
        CPPUNIT_ASSERT_EQUAL(invalidEncoding, AnyP::Uri::DecodeOrDupe(invalidEncoding));
    };
}

int
main(int argc, char *argv[])
{
    return MyTestProgram().run(argc, argv);
}

