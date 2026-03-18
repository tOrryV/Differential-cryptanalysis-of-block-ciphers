import os
import subprocess
import time
from random import randrange


def build_inverse_s_block(s_block):
    """
    Build the inverse substitution box for the given 4-bit S-box.

    This function constructs the inverse mapping of the substitution box
    used in the Heys cipher. For each input-output pair of the original
    S-box, it places the input value into the position indexed by the
    corresponding output value. The resulting inverse S-box is used during
    decryption and in the inverse substitution step of differential analysis.

    Parameters:
        s_block: A list of 16 integers representing the direct 4-bit S-box.

    Returns:
        A list of 16 integers representing the inverse 4-bit S-box.
    """
    inv = [0] * 16
    for x, y in enumerate(s_block):
        inv[y] = x
    return inv


def write_blocks_to_file(filename, blocks):
    """
    Write 16-bit blocks to a binary file.

    This function saves a sequence of 16-bit integers to a file in
    little-endian binary format and creates missing directories if needed.

    Parameters:
        filename: Path to the output binary file.
        blocks: A list of 16-bit integers to write.

    Returns:
        Nothing. The function writes data to the file.
    """

    os.makedirs(os.path.dirname(filename), exist_ok=True)

    with open(filename, "wb") as file:
        for block in blocks:
            file.write(block.to_bytes(2, byteorder="little"))


def read_blocks_from_file(filename):
    """
    Read 16-bit blocks from a binary file.

    This function reads binary data from a file, interprets it as a sequence
    of 16-bit little-endian integers, and returns them as a list.

    Parameters:
        filename: Path to the input binary file.

    Returns:
        A list of 16-bit integers read from the file.
    """
    blocks = []

    with open(filename, "rb") as file:
        data = file.read()

    for index in range(0, len(data), 2):
        block = int.from_bytes(data[index:index + 2], byteorder="little")
        blocks.append(block)

    return blocks


def get_input_filename(test_index, version):
    """
    Build the filename for an input binary file.

    This function creates the path to the input file for a given test
    index and version label.

    Parameters:
        test_index: The index of the current test.
        version: A string identifying the file version.

    Returns:
        A string containing the path to the input binary file.
    """
    return os.path.join("inputs", f"input_{test_index}_{version}.bin")


def get_output_filename(test_index, version):
    """
    Build the filename for an output binary file.

    This function creates the path to the output file for a given test
    index and version label.

    Parameters:
        test_index: The index of the current test.
        version: A string identifying the file version.

    Returns:
        A string containing the path to the output binary file.
    """
    return os.path.join("outputs", f"output_{test_index}_{version}.bin")


def run_heys_encrypt(exe_path, sbox_number, input_file, output_file, key_file=None):
    """
    Run the external Heys encryption program.

    This function starts the external executable in encryption mode
    using the specified S-box, input file, output file, and optional key file.

    Parameters:
        exe_path: Path to the external executable.
        sbox_number: The number of the S-box configuration to use.
        input_file: Path to the input binary file.
        output_file: Path to the output binary file.
        key_file: Optional path to a file containing the encryption key.

    Returns:
        Nothing. The function runs the external program.
    """
    command = [exe_path, "e", str(sbox_number), input_file, output_file]

    if key_file is not None:
        command.append(key_file)

    subprocess.run(command, check=True)


def create_statistical_materials(alpha, pair_count, test_index, exe_path, sbox_number, key_file=None):
    """
    Generate ciphertext pairs for differential analysis.

    This function creates random plaintext pairs with a fixed input
    difference alpha, encrypts them using the external Heys program,
    and returns the corresponding ciphertext pairs.

    Parameters:
        alpha: A 16-bit input difference used to create paired plaintexts.
        pair_count: The number of plaintext pairs to generate.
        test_index: The index of the current test, used in file naming.
        exe_path: Path to the external Heys executable.
        sbox_number: The number of the S-box configuration to use.
        key_file: Optional path to a file containing the encryption key.

    Returns:
        A tuple of two lists:
            - the ciphertexts of the original plaintexts,
            - the ciphertexts of the modified plaintexts.
    """
    plain_texts = [randrange(0, 65536) for _ in range(pair_count)]
    mutated_plain_texts = [text ^ alpha for text in plain_texts]

    input_orig = get_input_filename(test_index + 1, "orig")
    input_mut = get_input_filename(test_index + 1, "mut")
    output_orig = get_output_filename(test_index + 1, "orig")
    output_mut = get_output_filename(test_index + 1, "mut")

    write_blocks_to_file(input_orig, plain_texts)
    write_blocks_to_file(input_mut, mutated_plain_texts)

    run_heys_encrypt(exe_path, sbox_number, input_orig, output_orig, key_file)
    run_heys_encrypt(exe_path, sbox_number, input_mut, output_mut, key_file)

    cipher_texts = read_blocks_from_file(output_orig)
    mutated_cipher_texts = read_blocks_from_file(output_mut)

    return cipher_texts, mutated_cipher_texts


def measure_time(func, *args):
    start_time = time.time()
    result = func(*args)
    end_time = time.time()
    execution_time = end_time - start_time
    return result, execution_time
