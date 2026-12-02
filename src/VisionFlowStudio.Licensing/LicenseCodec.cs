using System;
using System.IO;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Text;

namespace VisionFlowStudio.Licensing
{
    public static class LicenseConstants
    {
        public const string ProductId = "VisionFlowStudio";
        public const string LicensePrefix = "VFS1";

        // Only the public key is shipped with the application. The private key belongs to the
        // offline license issuer and must never be copied to a customer computer.
        // 本公钥是与 license-admin\VisionFlowStudio.private.xml 配对的签发公钥（RSA 3072）。
        // 私钥一旦泄露或丢失，只能用 --generate-key-pair 重新生成密钥对并重新编译发布，届时旧许可全部失效。
        public const string PublicKeyXml = "<RSAKeyValue><Modulus>7Eervf2uymaEZkRFIY3nAYqgEi1ytgLZJtVbD9Yn8cQK9lY8b4UTWI2EMx5HGJMPI4m9qUg+LULpaovzKKNwInT7VOI0wwLJhhE8X2yW/OipiIfis/5XK8TbnPBt6U92yf0V6u8qOAARtRjQA0Vpg35i2C2gnFadhVLiW9ZEkpT7U6+nE1zpoTLbsdCLGh844MvVbJihEWxRUhQhO93Woke512vwjuZdFeu3GhgMkA+i0YvfbPCTQitxLl+c690T8y3yNCfs/d10G+X2MJ6/K0xWzt1BnjT1XahmG1l6zcn8Ub4HFXpDOHdhtM8+55H+3VlLG/3Y90eir47xB+gW5hiRtlZTMCS0esIR0+aA7PIn6FRF9e+dg/H/dekUYt77WUEC+jzk+M5uINFosRlip+lbquPZY0y2CGkipzRCIjdt954fXVyYXGumx416jrYZU9aKD2EMZp7JjsgTbFsWRs3+9iX8bgt+hzkrmqSzxqvR2isNWHEYNFy+sXtL8B0d</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>";
    }

    public static class LicenseCodec
    {
        public static string CreateLicense(LicensePayload payload, string privateKeyXml)
        {
            if (payload == null) throw new ArgumentNullException(nameof(payload));
            if (string.IsNullOrWhiteSpace(privateKeyXml)) throw new ArgumentException("Private key is required.", nameof(privateKeyXml));

            var json = Serialize(payload);
            var data = Encoding.UTF8.GetBytes(json);
            byte[] signature;
            using (var rsa = CreateRsa())
            {
                rsa.FromXmlString(privateKeyXml);
                signature = rsa.SignData(data, CryptoConfig.MapNameToOID("SHA256"));
            }
            return LicenseConstants.LicensePrefix + "." + ToBase64Url(data) + "." + ToBase64Url(signature);
        }

        public static LicenseValidationResult Validate(string licenseKey, string machineCode = null,
            DateTime? utcNow = null, string publicKeyXml = null)
        {
            if (string.IsNullOrWhiteSpace(licenseKey))
                return LicenseValidationResult.Failure(LicenseErrorCode.Missing, "No license is installed.");

            try
            {
                var normalized = RemoveWhitespace(licenseKey);
                var parts = normalized.Split('.');
                if (parts.Length != 3 || !string.Equals(parts[0], LicenseConstants.LicensePrefix, StringComparison.Ordinal))
                    return LicenseValidationResult.Failure(LicenseErrorCode.InvalidFormat, "The license format is invalid.");

                var data = FromBase64Url(parts[1]);
                var signature = FromBase64Url(parts[2]);
                using (var rsa = CreateRsa())
                {
                    rsa.FromXmlString(publicKeyXml ?? LicenseConstants.PublicKeyXml);
                    if (!rsa.VerifyData(data, CryptoConfig.MapNameToOID("SHA256"), signature))
                        return LicenseValidationResult.Failure(LicenseErrorCode.InvalidSignature, "The license signature is invalid.");
                }

                var payload = Deserialize(Encoding.UTF8.GetString(data));
                if (payload == null || payload.FormatVersion != 1)
                    return LicenseValidationResult.Failure(LicenseErrorCode.InvalidFormat, "The license version is not supported.");
                if (!string.Equals(payload.ProductId, LicenseConstants.ProductId, StringComparison.Ordinal))
                    return LicenseValidationResult.Failure(LicenseErrorCode.WrongProduct, "The license belongs to another product.", payload);

                var expectedMachine = MachineFingerprint.NormalizeMachineCode(machineCode ?? MachineFingerprint.GetMachineCode());
                var licensedMachine = MachineFingerprint.NormalizeMachineCode(payload.MachineCode);
                if (!string.Equals(expectedMachine, licensedMachine, StringComparison.Ordinal))
                    return LicenseValidationResult.Failure(LicenseErrorCode.WrongMachine, "The license does not belong to this computer.", payload);

                var now = utcNow ?? DateTime.UtcNow;
                if (payload.IssuedUtcTicks > 0 && payload.IssuedUtc > now.AddMinutes(10))
                    return LicenseValidationResult.Failure(LicenseErrorCode.NotYetValid, "The license is not valid yet. Check the system time.", payload);
                if (payload.ExpiresUtc.HasValue && now > payload.ExpiresUtc.Value)
                    return LicenseValidationResult.Failure(LicenseErrorCode.Expired, "The license has expired.", payload);
                return LicenseValidationResult.Success(payload);
            }
            catch (FormatException exception)
            {
                return LicenseValidationResult.Failure(LicenseErrorCode.InvalidFormat, exception.Message);
            }
            catch (CryptographicException exception)
            {
                return LicenseValidationResult.Failure(LicenseErrorCode.InvalidSignature, exception.Message);
            }
            catch (Exception exception)
            {
                return LicenseValidationResult.Failure(LicenseErrorCode.InvalidFormat, exception.Message);
            }
        }

        private static RSACryptoServiceProvider CreateRsa()
        {
            var parameters = new CspParameters { ProviderType = 24 };
            return new RSACryptoServiceProvider(parameters) { PersistKeyInCsp = false };
        }

        private static string Serialize(LicensePayload payload)
        {
            var serializer = new DataContractJsonSerializer(typeof(LicensePayload));
            using (var stream = new MemoryStream())
            {
                serializer.WriteObject(stream, payload);
                return Encoding.UTF8.GetString(stream.ToArray());
            }
        }

        private static LicensePayload Deserialize(string json)
        {
            var serializer = new DataContractJsonSerializer(typeof(LicensePayload));
            using (var stream = new MemoryStream(Encoding.UTF8.GetBytes(json)))
                return serializer.ReadObject(stream) as LicensePayload;
        }

        private static string ToBase64Url(byte[] value)
        {
            return Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        private static byte[] FromBase64Url(string value)
        {
            var padded = value.Replace('-', '+').Replace('_', '/');
            switch (padded.Length % 4)
            {
                case 2: padded += "=="; break;
                case 3: padded += "="; break;
            }
            return Convert.FromBase64String(padded);
        }

        private static string RemoveWhitespace(string value)
        {
            var builder = new StringBuilder(value.Length);
            foreach (var character in value)
                if (!char.IsWhiteSpace(character)) builder.Append(character);
            return builder.ToString();
        }
    }
}
