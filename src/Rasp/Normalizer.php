<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

/**
 * Brings request values into the canonical form the detectors work on.
 *
 * @internal
 */
final class Normalizer
{
    private const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';

    private const LOWER = 'abcdefghijklmnopqrstuvwxyz';

    private const ENTITIES = [
        'lt' => '<', 'gt' => '>', 'quot' => '"', 'apos' => '\'', 'amp' => '&', 'nbsp' => ' ', 'colon' => ':',
        'sol' => '/', 'bsol' => '\\', 'lpar' => '(', 'rpar' => ')', 'semi' => ';', 'tab' => "\t", 'newline' => "\n",
        'lsqb' => '[', 'rsqb' => ']', 'lbrace' => '{', 'rbrace' => '}', 'dollar' => '$', 'period' => '.',
        'equals' => '=', 'num' => '#', 'excl' => '!', 'grave' => '`', 'vert' => '|', 'ast' => '*',
    ];

    /**
     * JavaScript and JSON escapes, and HTML entities.
     */
    private const ESCAPES = '~\\\\(?:u([0-9a-f]{4})|x([0-9a-f]{2}))'
        . '|&(?:#(?:x([0-9a-f]{1,8})|([0-9]{1,8}));?'
        . '|(lt|gt|quot|apos|amp|nbsp|colon|sol|bsol|lpar|rpar|semi|tab|newline|lsqb|rsqb|lbrace|rbrace|dollar|period|equals|num|excl|grave|vert|ast);)';

    /**
     * Comments with their content, except for MySQL's executable comments, whose content runs.
     */
    private const COMMENTS = '|/\*(?:![0-9]*+|.*?(?:\*/|\z))|\*/';

    private const COMMENT_DELIMITERS = '|/\*(?:![0-9]*+)?+|\*/';

    /**
     * @var array<string, string>|null
     */
    private static $unicodeMap;

    private function __construct()
    {
    }

    /**
     * Percent-decodes twice, decodes escapes and entities, folds fullwidth forms to ASCII, lowercases ASCII letters,
     * replaces SQL comments by a space and collapses whitespace to one space or newline.
     */
    public static function normalize(string $value): string
    {
        return self::getForms($value)[0];
    }

    /**
     * Returns the normalized value, followed by its form with the content of comments when it has any: what is a comment
     * in SQL is live in HTML.
     *
     * @return non-empty-array<int, string>
     */
    public static function getForms(string $value): array
    {
        for ($i = 0; $i < 2 && strpos($value, '%') !== false; ++$i) {
            $value = self::percentDecode($value);
        }

        if (strpbrk($value, '\\&') !== false || strpos($value, '/*') !== false || strpos($value, '*/') !== false) {
            $hasCommentContent = false;
            $stripped = preg_replace_callback(self::ESCAPES . self::COMMENTS . '~is', static function (array $match) use (&$hasCommentContent): string {
                if (strncmp($match[0], '/*', 2) === 0 && strncmp($match[0], '/*!', 3) !== 0) {
                    $hasCommentContent = $hasCommentContent || trim($match[0], "/* \t\r\n") !== '';
                }

                return self::decodeEscape($match);
            }, $value);

            // When PCRE gives up on the comments, the form that keeps them is still inspected.
            if ($hasCommentContent || $stripped === null) {
                $kept = preg_replace_callback(self::ESCAPES . self::COMMENT_DELIMITERS . '~i', static function (array $match): string {
                    return self::decodeEscape($match);
                }, $value) ?? $value;

                return [self::fold($stripped ?? $value), self::fold($kept)];
            }

            $value = $stripped;
        }

        return [self::fold($value)];
    }

    private static function fold(string $value): string
    {
        // strtolower() depends on the locale before PHP 8.
        $value = strtr($value, self::UPPER, self::LOWER);

        if (strpbrk($value, "\xC2\xE2\xE3\xEF") !== false) {
            $value = strtr($value, self::getUnicodeMap());
        }

        $value = strtr($value, "\t\f\v\r", "   \n");

        if (strpos($value, '  ') !== false || strpos($value, "\n") !== false) {
            $value = preg_replace_callback('~[ \n]{2,}+~', static function (array $match): string {
                return strpos($match[0], "\n") !== false ? "\n" : ' ';
            }, $value) ?? $value;
        }

        return $value;
    }

    /**
     * Decodes %XX and %uXXXX.
     */
    private static function percentDecode(string $value): string
    {
        if (stripos($value, '%u') === false) {
            return rawurldecode($value);
        }

        return preg_replace_callback('~%(?:u([0-9a-f]{4})|([0-9a-f]{2}))~i', static function (array $match): string {
            return $match[1] !== '' ? self::chr((int) hexdec($match[1])) : \chr((int) hexdec($match[2]) & 0xFF);
        }, $value) ?? rawurldecode($value);
    }

    /**
     * @param array<int|string, string> $match
     */
    private static function decodeEscape(array $match): string
    {
        if ($match[0][0] === '/' || $match[0][0] === '*') {
            return ' ';
        }

        if (isset($match[5]) && $match[5] !== '') {
            return self::ENTITIES[strtr($match[5], self::UPPER, self::LOWER)] ?? $match[0];
        }

        if (isset($match[4]) && $match[4] !== '') {
            $codePoint = (int) $match[4];
        } else {
            $codePoint = (int) hexdec(($match[1] ?? '') . ($match[2] ?? '') . ($match[3] ?? ''));
        }

        return $codePoint > 0x10FFFF ? $match[0] : self::chr($codePoint);
    }

    private static function chr(int $codePoint): string
    {
        if ($codePoint >= 0 && $codePoint < 0x80) {
            return \chr($codePoint);
        }

        $char = mb_chr($codePoint, 'UTF-8');

        return \is_string($char) ? $char : "\u{FFFD}";
    }

    /**
     * @return array<string, string>
     */
    private static function getUnicodeMap(): array
    {
        if (self::$unicodeMap === null) {
            $map = [
                "\u{2028}" => "\n", "\u{2029}" => "\n", "\u{85}" => "\n",
                "\u{200B}" => '', "\u{FEFF}" => '',
            ];

            foreach ([0xA0, 0x2000, 0x2001, 0x2002, 0x2003, 0x2009, 0x200A, 0x3000] as $space) {
                $map[self::chr($space)] = ' ';
            }

            for ($codePoint = 0xFF01; $codePoint <= 0xFF5E; ++$codePoint) {
                $map[self::chr($codePoint)] = strtr(\chr($codePoint - 0xFEE0), self::UPPER, self::LOWER);
            }

            self::$unicodeMap = $map;
        }

        return self::$unicodeMap;
    }
}
