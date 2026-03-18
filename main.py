import pandas as pd
import analysis as a
from attack import refine_key_candidates
from heys import HeysCipher
from utils import build_inverse_s_block, measure_time


def main():
    """
    Run the full differential cryptanalysis workflow for the Heys cipher.

    This function initializes the cipher, builds the S-box differential
    distribution table, searches for high-probability 5-round differentials,
    prints the best and top differential characteristics, and then performs
    an iterative last-round key recovery attack using the selected differentials.

    """
    print("=" * 72)
    print("DIFFERENTIAL CRYPTANALYSIS OF THE HEYS CIPHER")
    print("=" * 72)

    # --- 1. Initialize cipher ---
    print("\n[1] Initializing cipher...")

    s_block = [0xA, 0x9, 0xD, 0x6, 0xE, 0xB, 0x4, 0x5, 0xF, 0x1, 0x3, 0xC, 0x7, 0x0, 0x8, 0x2]
    inv_s_block = build_inverse_s_block(s_block)
    heys = HeysCipher(s_block, inv_s_block)

    print("S-box:         ", [hex(x) for x in s_block])
    print("Inverse S-box: ", [hex(x) for x in inv_s_block])

    # --- 2. Build S-box Differential Distribution Table ---
    print("\n" + "=" * 72)
    print("[2] Building S-box Differential Distribution Table (DDT)...")
    print("=" * 72)

    ddt, ddt_time = measure_time(a.build_sbox_ddt, heys)

    pd.set_option("display.max_columns", None)
    pd.set_option("display.width", None)
    print(pd.DataFrame(ddt).round(3))
    print(f"\n[+] DDT built in {ddt_time:.6f} s")

    # --- 3. Search for 5-round differentials ---
    print("\n" + "=" * 72)
    print("[3] Searching for high-probability 5-round differentials...")
    print("=" * 72)

    all_results, all_results_time = measure_time(a.search_all_five_round_differentials, ddt, heys, 0.0001)
    print(f"\n[+] 5-round differentials found in {all_results_time:.6f} s")

    # --- 4. Print best result for each alpha ---
    print("\n" + "=" * 72)
    print("[4] Best 5-round differential for each input difference")
    print("=" * 72)

    a.print_differentials(all_results, mode="best_per_alpha")

    # --- 5. Sort all found differentials globally ---
    sorted_differentials = a.sort_all_differentials(all_results)

    # --- 6. Print top global differentials ---
    print("\n" + "=" * 72)
    print("[5] Top 10 global 5-round differentials")
    print("=" * 72)

    a.print_differentials(sorted_differentials, mode="top", limit=10)

    # --- 7. Take the best differential for the attack ---
    best_differential, best_probability = sorted_differentials[0]
    alpha, beta = best_differential

    print("\n" + "=" * 72)
    print("[6] Best differential selected for the attack")
    print("=" * 72)
    print(f"alpha       = 0x{alpha:04X}")
    print(f"beta        = 0x{beta:04X}")
    print(f"probability = {best_probability:.10f}")

    # --- 8. Set attack parameters ---
    exe_path = "heys.exe"
    sbox_number = 1
    pair_count = 10000
    max_iterations = 5

    ciphertext_pairs_per_iteration = pair_count
    ciphertexts_per_iteration = pair_count * 2
    max_total_ciphertexts = ciphertexts_per_iteration * max_iterations

    print("\n" + "=" * 72)
    print("[7] Starting iterative last-round key recovery attack")
    print("=" * 72)
    print(f"Executable path                  : {exe_path}")
    print(f"S-box configuration number       : {sbox_number}")
    print(f"Plaintext pairs per iteration    : {pair_count}")
    print(f"Ciphertext pairs per iteration   : {ciphertext_pairs_per_iteration}")
    print(f"Ciphertexts per iteration        : {ciphertexts_per_iteration}")
    print(f"Maximum number of iterations     : {max_iterations}")
    print(f"Maximum total ciphertexts used   : {max_total_ciphertexts}")

    final_candidates, final_candidates_time = measure_time(refine_key_candidates, sorted_differentials,
                                                           heys, exe_path, sbox_number, pair_count, max_iterations)
    print(f"\n[+] Last-round key recovery attack completed in {final_candidates_time:.6f} s")

    print("\n" + "=" * 72)
    print("[8] Final result")
    print("=" * 72)
    print("Recovered last-round key candidates:")
    print(final_candidates)


if __name__ == '__main__':
    main()
