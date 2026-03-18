from utils import create_statistical_materials


def build_inv_last_round_table(heys):
    """
    Build a lookup table for the inverse transformation of the last cipher round.

    This function precomputes the values obtained by applying the permutation
    layer followed by the inverse substitution layer to every possible 16-bit
    input value. Such a table is used to speed up the partial inversion of the
    last round during differential cryptanalysis when testing candidate round keys.

    Parameters:
        heys: An instance of the Heys cipher that provides the permutation
              and inverse substitution operations.

    Returns:
        A list of 65536 integers, where the value at position x equals
        inverse_sbox(permutation(x)) for the corresponding 16-bit input x.
    """
    table = [0] * 65536

    for x in range(65536):
        table[x] = heys.substitution(heys.permutation(x), False)

    return table


def calc_beta(c1, c2, key_guess, inv_last_round_table):
    """
    Compute the output difference after partial inversion of the last round.

    This function uses a guessed last-round key and the precomputed inverse
    last-round table to derive the intermediate values for two ciphertexts
    and then computes their difference.

    Parameters:
        c1: The first ciphertext block.
        c2: The second ciphertext block.
        key_guess: A candidate value of the last-round key.
        inv_last_round_table: A precomputed table for the inverse
                              last-round transformation.

    Returns:
        A 16-bit difference obtained after partial inversion of the last round.
    """

    return inv_last_round_table[c1 ^ key_guess] ^ inv_last_round_table[c2 ^ key_guess]


def check_key(key_guess, cipher_texts, mutated_cipher_texts, beta, inv_last_round_table, current_best_score=0):
    """
    Evaluate one candidate of the last-round key.

    This function checks how many ciphertext pairs produce the expected
    difference beta after partial inversion of the last round with the
    guessed key. It uses early stopping if the key can no longer beat
    the current best score.

    Parameters:
        key_guess: A candidate value of the last-round key.
        cipher_texts: A list of ciphertexts obtained from original plaintexts.
        mutated_cipher_texts: A list of ciphertexts obtained from modified plaintexts.
        beta: The expected output difference used in the attack.
        inv_last_round_table: A precomputed table for the inverse
                              last-round transformation.
        current_best_score: The best score found so far among all tested keys.

    Returns:
        The number of ciphertext pairs for which the guessed key produces
        the expected difference beta.
    """
    success_count = 0
    total_pairs = len(cipher_texts)

    for pair_index, (c1, c2) in enumerate(zip(cipher_texts, mutated_cipher_texts)):
        beta_candidate = calc_beta(c1, c2, key_guess, inv_last_round_table)

        if beta_candidate == beta:
            success_count += 1

        remaining_pairs = total_pairs - pair_index - 1
        max_possible_score = success_count + remaining_pairs

        if max_possible_score < current_best_score:
            return success_count

    return success_count


def recover_last_round_key(beta, heys, cipher_texts, mutated_cipher_texts, candidate_keys=None, inv_last_round_table=None):
    """
    Recover the most likely candidates of the last-round key.

    This function tests all given key candidates against the expected
    difference beta, assigns a score to each candidate based on the
    number of matching ciphertext pairs, and returns the candidates
    with the highest score.

    Parameters:
        beta: The expected output difference used for key recovery.
        heys: An instance of the Heys cipher.
        cipher_texts: A list of ciphertexts obtained from original plaintexts.
        mutated_cipher_texts: A list of ciphertexts obtained from modified plaintexts.
        candidate_keys: An optional list of key candidates to test.
                        If not provided, all 16-bit keys are tested.
        inv_last_round_table: An optional precomputed table for the inverse
                              last-round transformation.

    Returns:
        A list of candidate keys that achieved the highest score.
    """
    if candidate_keys is None:
        candidate_keys = list(range(65536))

    if inv_last_round_table is None:
        inv_last_round_table = build_inv_last_round_table(heys)

    key_scores = []
    best_score = -1

    for key_guess in candidate_keys:
        score = check_key(
            key_guess,
            cipher_texts,
            mutated_cipher_texts,
            beta,
            inv_last_round_table,
            current_best_score=best_score
        )

        key_scores.append((key_guess, score))

        if score > best_score:
            best_score = score

    best_candidates = [
        key for key, score in key_scores
        if score == best_score
    ]

    print(f"Best score: {best_score}")
    print(f"Candidate keys: {best_candidates}")

    return best_candidates


def refine_key_candidates(sorted_differentials, heys, exe_path, sbox_number, pair_count=1000, max_iterations=5):
    """
    Refine the set of candidate last-round keys using several top differentials.

    This function applies the best differentials one by one, generates
    statistical materials for each of them, and repeatedly filters the
    candidate keys by keeping only the most likely ones after each step.

    Parameters:
        sorted_differentials: A list of differentials of the form
                              ((alpha, beta), probability), sorted by probability.
        heys: An instance of the Heys cipher.
        exe_path: Path to the external Heys executable.
        sbox_number: The number of the S-box configuration to use.
        pair_count: The number of plaintext pairs generated for each iteration.
        max_iterations: The maximum number of top differentials to use.

    Returns:
        A list of refined candidate keys for the last round.
    """
    candidate_keys = None
    inv_last_round_table = build_inv_last_round_table(heys)

    for iteration, ((alpha, beta), probability) in enumerate(sorted_differentials[:max_iterations]):
        print(f"\nIteration {iteration + 1}")
        print(f"Using differential: alpha = 0x{alpha:04X}, beta = 0x{beta:04X}, probability = {probability:.10f}")

        cipher_texts, mutated_cipher_texts = create_statistical_materials(
            alpha=alpha,
            pair_count=pair_count,
            test_index=iteration,
            exe_path=exe_path,
            sbox_number=sbox_number,
            key_file=None
        )

        candidate_keys = recover_last_round_key(
            beta=beta,
            heys=heys,
            cipher_texts=cipher_texts,
            mutated_cipher_texts=mutated_cipher_texts,
            candidate_keys=candidate_keys,
            inv_last_round_table=inv_last_round_table
        )

        if len(candidate_keys) == 1:
            print("\nKey recovered uniquely.")
            break

    return candidate_keys