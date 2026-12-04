<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\Oauth\Transaction;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use Waffle\Commons\Auth\Oauth\Transaction\OauthTransaction;
use Waffle\Commons\Auth\Oauth\Transaction\OauthTransactionCodec;
use WaffleTests\Commons\Auth\AbstractTestCase;

/**
 * S-A07-06: `returnTo` is only ever a local path; a hostile value fails closed
 * to `/` at minting and on decode.
 */
#[CoversClass(OauthTransaction::class)]
#[CoversClass(OauthTransactionCodec::class)]
final class OauthTransactionReturnToTest extends AbstractTestCase
{
    /** A test-only HMAC key: 42 raw bytes, outside the hex and base64 alphabets. */
    private const string KEY_MATERIAL = 'oauth.return-to-test:0123456789-abcdefghij';

    /**
     * @return iterable<string, array{string}>
     */
    public static function hostile(): iterable
    {
        yield 'absolute url' => ['https://evil.example/landing'];
        yield 'protocol relative' => ['//evil.example'];
        yield 'backslash authority' => ['/\\evil.example'];
        yield 'backslash later' => ['/a\\b'];
        yield 'javascript' => ['javascript:alert(1)'];
        yield 'relative' => ['dashboard'];
        yield 'empty' => [''];
        yield 'tab' => ["/\t/evil.example"];
        yield 'newline' => ["/ok\r\nLocation: https://evil.example"];
        yield 'delete' => ["/ok\x7F"];
    }

    #[DataProvider('hostile')]
    public function testHostileValuesFailClosedToTheRoot(string $returnTo): void
    {
        self::assertSame('/', OauthTransaction::start($returnTo)->returnTo);
        self::assertSame('/', new OauthTransaction('s', 'n', 'v', $returnTo)->returnTo);
    }

    public function testLocalPathsAreKept(): void
    {
        self::assertSame('/dashboard?tab=1#top', OauthTransaction::start('/dashboard?tab=1#top')->returnTo);
        self::assertSame('/', OauthTransaction::start()->returnTo);
    }

    public function testADecodedCookieIsCheckedAgain(): void
    {
        $secret = self::KEY_MATERIAL;
        $payload = rtrim(
            strtr(
                base64_encode((string) json_encode([
                    'st' => 's',
                    'no' => 'n',
                    'cv' => 'v',
                    'rt' => '//evil.example',
                    'iat' => time(),
                ], JSON_UNESCAPED_SLASHES)),
                '+/',
                '-_',
            ),
            '=',
        );
        $cookie = $payload . '.' . hash_hmac('sha256', $payload, $secret);

        self::assertSame('/', new OauthTransactionCodec($secret)->decode($cookie)->returnTo);
    }
}
